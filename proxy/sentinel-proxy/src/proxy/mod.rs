use crate::config::model::*;
use crate::config::route_requires_body;
use crate::extractor::jwt::JwtVerifierRegistry;
use crate::extractor::{AuthzPlan, ExtractionEngine, IncomingRequestContext};
use crate::pdp::{PdpClient, PdpDecision};
use crate::routing::RouteMatcher;
use crate::telemetry::{
    current_span_traceparent, ensure_traceparent, extract_parent_context, ProxyMetrics,
};
use anyhow::Result;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tracing::{debug, error, info, info_span, warn, Instrument};
use tracing_opentelemetry::OpenTelemetrySpanExt;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct ProxyState {
    pub config: ProxyConfig,
    pub router: RouteMatcher,
    pub route_needs_body: Vec<bool>,
    pub extractor: ExtractionEngine,
    pub pdp: Arc<dyn PdpClient>,
    pub metrics: Arc<ProxyMetrics>,
    pub upstream_base: String,
    pub effective_strip_headers: Vec<String>,
    pub upstream_client: Client<HttpConnector, ProxyBody>,
}

impl ProxyState {
    pub fn new(
        config: ProxyConfig,
        pdp: Arc<dyn PdpClient>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Self> {
        let router = RouteMatcher::compile(&config.routes)?;
        let route_needs_body = config
            .routes
            .iter()
            .map(|r| route_requires_body(&config, r))
            .collect();
        let jwt_registry = Arc::new(JwtVerifierRegistry::new(&config.jwt_verifiers)?);
        let extractor = ExtractionEngine::from_config(&config, jwt_registry);

        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_millis(
            config.upstream.connect_timeout_ms,
        )));
        connector.set_nodelay(true);
        let upstream_client = Client::builder(TokioExecutor::new()).build(connector);

        let upstream_base = config.upstream.resolved_url().trim_end_matches('/').to_string();

        // Always strip configured inject_headers in addition to strip_client_headers
        // so callers can never spoof trusted headers on bypass or partial-header routes.
        let mut effective_strip_headers = config.upstream.strip_client_headers.clone();
        for h in [
            &config.upstream.inject_headers.decision,
            &config.upstream.inject_headers.policy_version,
            &config.upstream.inject_headers.principal_id,
            &config.upstream.inject_headers.tenant_id,
        ]
        .into_iter()
        .flatten()
        {
            if !effective_strip_headers
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(h))
            {
                effective_strip_headers.push(h.clone());
            }
        }

        Ok(Self {
            config,
            router,
            route_needs_body,
            extractor,
            pdp,
            metrics,
            upstream_base,
            effective_strip_headers,
            upstream_client,
        })
    }
}

pub async fn run_proxy_server(state: Arc<ProxyState>, listener: TcpListener) -> Result<()> {
    let holder = Arc::new(ArcSwap::from(state));
    run_proxy_server_hot(holder, listener).await
}

pub async fn run_proxy_server_hot(
    state_holder: Arc<ArcSwap<ProxyState>>,
    listener: TcpListener,
) -> Result<()> {
    let initial = state_holder.load();
    info!(
        listen = %listener.local_addr()?,
        upstream = %initial.upstream_base,
        pdp_endpoint = %initial.config.sentinel.endpoint,
        pdp_transport = ?initial.config.sentinel.transport,
        "sentinel-proxy listening (hot-reload enabled)"
    );

    loop {
        let (stream, remote_addr) = listener.accept().await?;
        let state_holder = state_holder.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req: Request<Incoming>| {
                let state = state_holder.load_full();
                async move { Ok::<_, Infallible>(handle_request(state, req, remote_addr).await) }
            });

            if let Err(err) = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                debug!(error = %err, "Connection closed with error");
            }
        });
    }
}

pub async fn run_admin_server(
    metrics: Arc<ProxyMetrics>,
    prometheus_enabled: bool,
    listener: TcpListener,
) -> Result<()> {
    info!(
        admin_listen = %listener.local_addr()?,
        "sentinel-proxy admin server listening (/healthz, /readyz, /metrics)"
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req: Request<Incoming>| {
                let metrics = metrics.clone();
                async move {
                    let resp = match req.uri().path() {
                        "/healthz" | "/readyz" => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(full_body(Bytes::from_static(b"{\"status\":\"ok\"}")))
                            .unwrap(),
                        "/metrics" if prometheus_enabled => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                            .body(full_body(Bytes::from(metrics.render_prometheus())))
                            .unwrap(),
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(full_body(Bytes::from_static(b"not found")))
                            .unwrap(),
                    };
                    Ok::<_, Infallible>(resp)
                }
            });

            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        });
    }
}

pub async fn handle_request(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
    remote_addr: SocketAddr,
) -> Response<ProxyBody> {
    let method_str = req.method().as_str().to_string();
    let path_str = req.uri().path().to_string();
    let parent_cx = extract_parent_context(req.headers());

    let root_span = info_span!(
        "sentinel.proxy.request",
        "http.request.method" = %method_str,
        "url.path" = %path_str,
        "sentinel.route" = tracing::field::Empty,
        "sentinel.decision" = tracing::field::Empty,
        "http.response.status_code" = tracing::field::Empty,
    );
    root_span.set_parent(parent_cx);

    let resp = handle_request_inner(state, req, remote_addr)
        .instrument(root_span.clone())
        .await;
    root_span.record("http.response.status_code", resp.status().as_u16() as i64);
    resp
}

async fn handle_request_inner(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
    remote_addr: SocketAddr,
) -> Response<ProxyBody> {
    state.metrics.inc_total();

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| path.clone());

    let incoming_tp = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok());
    let traceparent = ensure_traceparent(incoming_tp);

    // 0. Strict path safety check BEFORE route matching (prevents /public/../api/secret bypass)
    if !is_safe_request_path(&path) {
        state.metrics.inc_denied();
        warn!(method = %method, path = %path, "Rejected unsafe request path (traversal/encoding/double-slash)");
        return problem_response(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "Request path contains disallowed segments or encodings",
        );
    }

    // Reject duplicate Authorization headers to prevent parser disagreement
    if req.headers().get_all(http::header::AUTHORIZATION).iter().count() > 1 {
        state.metrics.inc_extraction_error();
        warn!(method = %method, path = %path, "Rejected request with duplicate Authorization headers");
        return problem_response(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "Duplicate Authorization headers are not permitted",
        );
    }

    // 1. Match route
    let Some(matched) = state.router.match_request(method.as_str(), &path) else {
        state.metrics.inc_denied();
        warn!(method = %method, path = %path, "No matching route configured (fail-closed 403)");
        return problem_response(
            StatusCode::FORBIDDEN,
            "Forbidden",
            "No matching authorization route configured",
        );
    };

    let route = &state.config.routes[matched.route_index];
    let needs_body = state.route_needs_body[matched.route_index];
    tracing::Span::current().record("sentinel.route", route.name.as_str());

    // Fast path for Bypass / Deny
    match route.authz {
        RouteAuthzMode::Bypass => {
            state.metrics.inc_bypassed();
            tracing::Span::current().record("sentinel.decision", "bypass");
            let (mut parts, body) = req.into_parts();
            sanitize_headers(&mut parts.headers, &state.effective_strip_headers);
            return forward_to_upstream(
                &state,
                parts.method,
                &path_and_query,
                parts.headers,
                body.boxed(),
                &traceparent,
            )
            .await;
        }
        RouteAuthzMode::Deny => {
            state.metrics.inc_denied();
            tracing::Span::current().record("sentinel.decision", "deny");
            return problem_response(
                StatusCode::FORBIDDEN,
                "Forbidden",
                &format!("Route '{}' denies access", route.name),
            );
        }
        RouteAuthzMode::Enforce | RouteAuthzMode::Shadow => {}
    }

    // 2. Collect headers & optional bounded body
    let (mut parts, body) = req.into_parts();
    let mut header_map = HashMap::with_capacity(parts.headers.len());
    for (k, v) in &parts.headers {
        if let Ok(val) = v.to_str() {
            header_map
                .entry(k.as_str().to_ascii_lowercase())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(val);
                })
                .or_insert_with(|| val.to_string());
        }
    }
    let host = header_map.get("host").cloned();
    let client_ip = if state.config.server.trust_forwarded_headers {
        header_map
            .get("x-forwarded-for")
            .and_then(|v| v.split(',').next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| remote_addr.ip().to_string())
    } else {
        remote_addr.ip().to_string()
    };

    let req_timeout = Duration::from_millis(state.config.server.request_timeout_ms);

    let (body_bytes, upstream_body): (Option<Vec<u8>>, ProxyBody) = if needs_body {
        let limited = Limited::new(body, state.config.server.max_body_bytes);
        match tokio::time::timeout(req_timeout, limited.collect()).await {
            Ok(Ok(collected)) => {
                let bytes = collected.to_bytes();
                let vec = bytes.to_vec();
                (Some(vec), full_body(bytes))
            }
            Ok(Err(e)) => {
                state.metrics.inc_extraction_error();
                warn!(route = %route.name, error = %e, "Request body exceeded max_body_bytes or failed to read");
                return problem_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Payload Too Large",
                    &format!(
                        "Request body exceeds limit of {} bytes",
                        state.config.server.max_body_bytes
                    ),
                );
            }
            Err(_) => {
                state.metrics.inc_extraction_error();
                warn!(route = %route.name, "Timed out reading request body");
                return problem_response(
                    StatusCode::REQUEST_TIMEOUT,
                    "Request Timeout",
                    "Timed out reading request body",
                );
            }
        }
    } else {
        // Zero-copy streaming pass-through!
        (None, body.boxed())
    };

    // 3. Extract principal, action, resource, tenant, context (instrumented span)
    let extract_span = info_span!(
        "sentinel.proxy.extract",
        "sentinel.route" = %route.name,
        "sentinel.requires_body" = needs_body,
        "sentinel.app_id" = tracing::field::Empty,
        "sentinel.principal.id" = tracing::field::Empty,
        "sentinel.action" = tracing::field::Empty,
        "sentinel.resource.type" = tracing::field::Empty,
        "sentinel.resource.id" = tracing::field::Empty,
        "sentinel.plan_type" = tracing::field::Empty,
    );

    let plan = {
        let mut req_ctx = IncomingRequestContext::new(
            method.as_str().to_string(),
            path.clone(),
            query.as_deref(),
            host,
            client_ip,
            matched.path_params,
            header_map,
            body_bytes,
        );
        match state
            .extractor
            .build_plan(&state.config, route, &mut req_ctx)
            .instrument(extract_span.clone())
            .await
        {
            Ok(p) => {
                match &p {
                    AuthzPlan::Single(i) => {
                        extract_span.record("sentinel.plan_type", "single");
                        extract_span.record("sentinel.app_id", i.app_id.as_str());
                        extract_span.record("sentinel.principal.id", i.principal.id.as_str());
                        extract_span.record("sentinel.action", i.action.as_str());
                        extract_span.record("sentinel.resource.type", i.resource.entity_type.as_str());
                        extract_span.record("sentinel.resource.id", i.resource.id.as_str());
                    }
                    AuthzPlan::Batch(i) => {
                        extract_span.record("sentinel.plan_type", "batch");
                        extract_span.record("sentinel.app_id", i.app_id.as_str());
                        extract_span.record("sentinel.principal.id", i.principal.id.as_str());
                    }
                    AuthzPlan::Bypass => {
                        extract_span.record("sentinel.plan_type", "bypass");
                    }
                    AuthzPlan::Deny { .. } => {
                        extract_span.record("sentinel.plan_type", "deny");
                    }
                }
                p
            }
            Err(err) => {
                state.metrics.inc_extraction_error();
                tracing::Span::current().record("sentinel.decision", "extraction_error");
                let status =
                    StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::FORBIDDEN);
                warn!(route = %route.name, status = %status, error = %err, "Authorization extraction failed");
                return problem_response(status, "Authorization Extraction Failed", &err.to_string());
            }
        }
    };

    // 4. Call Sentinel PDP (instrumented child span — propagates its own traceparent to PDP!)
    let pdp_start = Instant::now();
    let pdp_span = info_span!(
        "sentinel.proxy.pdp_check",
        "sentinel.transport" = ?state.config.sentinel.transport,
        "sentinel.pdp.endpoint" = %state.config.sentinel.endpoint,
        "sentinel.decision.allowed" = tracing::field::Empty,
        "sentinel.decision.cached" = tracing::field::Empty,
        "sentinel.policy_version" = tracing::field::Empty,
        "sentinel.pdp.duration_ms" = tracing::field::Empty,
    );
    let (decision_res, principal_id_opt, tenant_id_opt) = match &plan {
        AuthzPlan::Bypass => {
            state.metrics.inc_bypassed();
            tracing::Span::current().record("sentinel.decision", "bypass");
            sanitize_headers(&mut parts.headers, &state.effective_strip_headers);
            return forward_to_upstream(
                &state,
                parts.method,
                &path_and_query,
                parts.headers,
                upstream_body,
                &traceparent,
            )
            .await;
        }
        AuthzPlan::Deny { reason } => {
            state.metrics.inc_denied();
            tracing::Span::current().record("sentinel.decision", "deny");
            return problem_response(StatusCode::FORBIDDEN, "Forbidden", reason);
        }
        AuthzPlan::Single(input) => {
            let res = async {
                let tp = current_span_traceparent(&traceparent);
                state.pdp.check_can(input, Some(&tp)).await
            }
            .instrument(pdp_span.clone())
            .await;
            (
                res,
                Some(input.principal.id.clone()),
                input.tenant_id.clone(),
            )
        }
        AuthzPlan::Batch(input) => {
            let res = async {
                let tp = current_span_traceparent(&traceparent);
                state.pdp.check_can_batch(input, Some(&tp)).await
            }
            .instrument(pdp_span.clone())
            .await;
            (
                res,
                Some(input.principal.id.clone()),
                input.tenant_id.clone(),
            )
        }
    };
    let pdp_elapsed_us = pdp_start.elapsed().as_micros() as u64;
    state.metrics.observe_pdp_duration_us(pdp_elapsed_us);
    pdp_span.record("sentinel.pdp.duration_ms", pdp_elapsed_us as f64 / 1000.0);

    let decision = match decision_res {
        Ok(d) => {
            pdp_span.record("sentinel.decision.allowed", d.allowed);
            pdp_span.record("sentinel.decision.cached", d.cached);
            pdp_span.record("sentinel.policy_version", d.policy_version);
            d
        }
        Err(err) => {
            state.metrics.inc_pdp_error();
            tracing::Span::current().record("sentinel.decision", "pdp_error");
            error!(route = %route.name, error = %err, "Sentinel PDP call failed");
            match state.config.sentinel.on_pdp_error {
                OnPdpError::Deny => {
                    return problem_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Authorization Service Unavailable",
                        "Unable to verify authorization with Sentinel PDP",
                    );
                }
                OnPdpError::Allow => PdpDecision {
                    allowed: true,
                    policy_version: 0,
                    policy_id: "fail-open".to_string(),
                    determining_policies: Vec::new(),
                    evaluation_duration_ms: 0.0,
                    cached: false,
                },
            }
        }
    };

    // 5. Enforce decision (respecting enforce vs shadow mode)
    let is_shadow = route.authz == RouteAuthzMode::Shadow
        || state.config.sentinel.enforcement_mode == EnforcementMode::Shadow;

    let decision_label = if decision.allowed {
        state.metrics.inc_allowed();
        "allow"
    } else if is_shadow {
        state.metrics.inc_shadow_denied();
        warn!(
            route = %route.name,
            method = %method,
            path = %path,
            policy_version = decision.policy_version,
            "SHADOW MODE: Sentinel denied request, forwarding to upstream anyway"
        );
        "shadow-deny"
    } else {
        state.metrics.inc_denied();
        tracing::Span::current().record("sentinel.decision", "deny");
        debug!(
            route = %route.name,
            method = %method,
            path = %path,
            policy_version = decision.policy_version,
            "Sentinel denied request"
        );
        return problem_response(
            StatusCode::FORBIDDEN,
            "Forbidden",
            "Access denied by Sentinel authorization policy",
        );
    };
    tracing::Span::current().record("sentinel.decision", decision_label);

    // 6. Sanitize & inject headers, then forward to upstream app
    sanitize_headers(&mut parts.headers, &state.effective_strip_headers);
    inject_sentinel_headers(
        &mut parts.headers,
        &state.config.upstream.inject_headers,
        decision_label,
        decision.policy_version,
        principal_id_opt.as_deref(),
        tenant_id_opt.as_deref(),
    );

    forward_to_upstream(
        &state,
        parts.method,
        &path_and_query,
        parts.headers,
        upstream_body,
        &traceparent,
    )
    .await
}

async fn forward_to_upstream(
    state: &ProxyState,
    method: http::Method,
    path_and_query: &str,
    mut headers: HeaderMap,
    body: ProxyBody,
    fallback_traceparent: &str,
) -> Response<ProxyBody> {
    let target_url = format!("{}{}", state.upstream_base, path_and_query);
    let forward_span = info_span!(
        "sentinel.proxy.upstream_forward",
        "http.request.method" = %method,
        "upstream.url" = %target_url,
        "http.response.status_code" = tracing::field::Empty,
    );

    async {
        let tp = current_span_traceparent(fallback_traceparent);
        inject_traceparent(&mut headers, &tp);

        let uri: Uri = match target_url.parse() {
            Ok(u) => u,
            Err(e) => {
                state.metrics.inc_upstream_error();
                error!(target = %target_url, error = %e, "Invalid upstream URI");
                return problem_response(
                    StatusCode::BAD_GATEWAY,
                    "Bad Gateway",
                    "Failed to construct upstream URL",
                );
            }
        };

        // Remove RFC 9110 §7.6.1 dynamic Connection-nominated hop-by-hop headers first
        let nominated: Vec<HeaderName> = headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
            .collect();
        for h in nominated {
            headers.remove(h);
        }

        // Remove static hop-by-hop headers before forwarding
        headers.remove("connection");
        headers.remove("keep-alive");
        headers.remove("proxy-authenticate");
        headers.remove("proxy-authorization");
        headers.remove("te");
        headers.remove("trailer");
        headers.remove("transfer-encoding");
        headers.remove("upgrade");
        headers.remove("host");

        let mut req_builder = Request::builder().method(method).uri(uri);
        if let Some(hdrs) = req_builder.headers_mut() {
            *hdrs = headers;
        }

        let upstream_req = match req_builder.body(body) {
            Ok(r) => r,
            Err(e) => {
                state.metrics.inc_upstream_error();
                error!(error = %e, "Failed to build upstream request");
                return problem_response(
                    StatusCode::BAD_GATEWAY,
                    "Bad Gateway",
                    "Failed to build upstream request",
                );
            }
        };

        let timeout = Duration::from_millis(state.config.server.request_timeout_ms);
        match tokio::time::timeout(timeout, state.upstream_client.request(upstream_req)).await {
            Ok(Ok(resp)) => {
                tracing::Span::current()
                    .record("http.response.status_code", resp.status().as_u16() as i64);
                resp.map(|b| b.boxed())
            }
            Ok(Err(e)) => {
                state.metrics.inc_upstream_error();
                error!(target = %target_url, error = %e, "Upstream request failed");
                problem_response(
                    StatusCode::BAD_GATEWAY,
                    "Bad Gateway",
                    "Upstream application is unreachable",
                )
            }
            Err(_) => {
                state.metrics.inc_upstream_error();
                error!(target = %target_url, timeout_ms = state.config.server.request_timeout_ms, "Upstream request timed out");
                problem_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Gateway Timeout",
                    "Upstream application timed out",
                )
            }
        }
    }
    .instrument(forward_span)
    .await
}

/// Reject raw request paths that could trigger proxy-vs-upstream path normalization mismatches:
/// dot-segments (`..`, `.`), double slashes (`//`), backslashes (`\`), null bytes (`%00`),
/// or percent-encoded slashes/backslashes/dots (`%2f`, `%5c`, `%2e`).
pub fn is_safe_request_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains("//") || path.contains('\\') || path.contains('\0') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%00")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%2e")
    {
        return false;
    }
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn sanitize_headers(headers: &mut HeaderMap, patterns: &[String]) {
    let keys_to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let lower = name.as_str();
            patterns.iter().any(|pat| {
                let p = pat.to_ascii_lowercase();
                if let Some(prefix) = p.strip_suffix('*') {
                    lower.starts_with(prefix)
                } else {
                    lower == p
                }
            })
        })
        .cloned()
        .collect();

    for key in keys_to_remove {
        headers.remove(key);
    }
}

fn inject_traceparent(headers: &mut HeaderMap, traceparent: &str) {
    if let Ok(val) = HeaderValue::from_str(traceparent) {
        headers.insert(HeaderName::from_static("traceparent"), val);
    }
}

fn inject_sentinel_headers(
    headers: &mut HeaderMap,
    cfg: &InjectHeadersConfig,
    decision: &str,
    policy_version: i64,
    principal_id: Option<&str>,
    tenant_id: Option<&str>,
) {
    if let Some(name) = &cfg.decision {
        insert_header(headers, name, decision);
    }
    if let Some(name) = &cfg.policy_version {
        insert_header(headers, name, &policy_version.to_string());
    }
    if let (Some(name), Some(pid)) = (&cfg.principal_id, principal_id) {
        insert_header(headers, name, pid);
    }
    if let (Some(name), Some(tid)) = (&cfg.tenant_id, tenant_id) {
        insert_header(headers, name, tid);
    }
}

fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) {
    if let (Ok(hname), Ok(hval)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(hname, hval);
    }
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

fn problem_response(status: StatusCode, title: &str, detail: &str) -> Response<ProxyBody> {
    let payload = json!({
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
    });
    let body = Bytes::from(serde_json::to_vec(&payload).unwrap_or_default());
    Response::builder()
        .status(status)
        .header("content-type", "application/problem+json")
        .body(full_body(body))
        .unwrap()
}
