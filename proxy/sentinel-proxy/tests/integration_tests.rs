use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use sentinel_proxy::config::parse_config_str;
use sentinel_proxy::pdp::build_pdp_client;
use sentinel_proxy::pdp::proto::authz_data_plane_server::{AuthzDataPlane, AuthzDataPlaneServer};
use sentinel_proxy::pdp::proto::{
    DataPlaneCanBatchItemResult, DataPlaneCanBatchRequest, DataPlaneCanBatchResponse,
    DataPlaneCanRequest, DataPlaneCanResponse, DataPlaneExplainRequest, DataPlaneExplainResponse,
    DataPlanePermissionsRequest, DataPlanePermissionsResponse,
};
use sentinel_proxy::proxy::{run_proxy_server, ProxyState};
use sentinel_proxy::telemetry::ProxyMetrics;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tonic::transport::Server as TonicServer;
use tonic::{Request as TonicRequest, Response as TonicResponse, Status};

struct MockPdp {
    calls: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl AuthzDataPlane for MockPdp {
    async fn check_can(
        &self,
        request: TonicRequest<DataPlaneCanRequest>,
    ) -> Result<TonicResponse<DataPlaneCanResponse>, Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let api_key = request
            .metadata()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if api_key != "test-secret-key" {
            return Err(Status::unauthenticated("invalid api key"));
        }

        let req = request.into_inner();
        let principal = req.principal.unwrap_or_default();
        let resource = req.resource.unwrap_or_default();

        // Allow alice on everything, allow bob only on 'view' and non-secret resources
        let allowed = match principal.id.as_str() {
            "alice" => true,
            "bob" => req.action == "view" && resource.id != "secret-doc",
            _ => false,
        };

        Ok(TonicResponse::new(DataPlaneCanResponse {
            allowed,
            decision: if allowed { "Allow" } else { "Deny" }.to_string(),
            policy_version: 7,
            determining_policies: vec!["policy0".to_string()],
            errors: vec![],
            evaluation_duration_ms: 0.42,
            policy_id: "default".to_string(),
        }))
    }

    async fn check_can_batch(
        &self,
        request: TonicRequest<DataPlaneCanBatchRequest>,
    ) -> Result<TonicResponse<DataPlaneCanBatchResponse>, Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        let principal = req.principal.unwrap_or_default();
        let results = req
            .items
            .into_iter()
            .map(|item| {
                let res_id = item.resource.map(|r| r.id).unwrap_or_default();
                let allowed = principal.id == "alice" && res_id != "locked-99";
                DataPlaneCanBatchItemResult {
                    correlation_id: item.correlation_id,
                    allowed,
                    decision: if allowed { "Allow" } else { "Deny" }.to_string(),
                    determining_policies: vec!["batch-policy".to_string()],
                    errors: vec![],
                }
            })
            .collect();

        Ok(TonicResponse::new(DataPlaneCanBatchResponse {
            policy_version: 7,
            results,
            evaluation_duration_ms: 0.65,
            policy_id: "default".to_string(),
        }))
    }

    async fn get_permissions(
        &self,
        _request: TonicRequest<DataPlanePermissionsRequest>,
    ) -> Result<TonicResponse<DataPlanePermissionsResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn explain_decision(
        &self,
        _request: TonicRequest<DataPlaneExplainRequest>,
    ) -> Result<TonicResponse<DataPlaneExplainResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

async fn spawn_mock_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_clone = hits.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let (parts, body) = req.into_parts();
                        let body_bytes = body.collect().await.unwrap().to_bytes();
                        let mut hdrs = serde_json::Map::new();
                        for (k, v) in &parts.headers {
                            if let Ok(s) = v.to_str() {
                                hdrs.insert(k.as_str().to_string(), Value::String(s.to_string()));
                            }
                        }
                        let echo = json!({
                            "method": parts.method.as_str(),
                            "uri": parts.uri.to_string(),
                            "headers": hdrs,
                            "body": String::from_utf8_lossy(&body_bytes),
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&echo).unwrap())))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            });
        }
    });

    (addr, hits)
}

async fn spawn_mock_pdp() -> (SocketAddr, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let svc = MockPdp {
        calls: calls.clone(),
    };
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    tokio::spawn(async move {
        let _ = TonicServer::builder()
            .add_service(AuthzDataPlaneServer::new(svc))
            .serve_with_incoming(incoming)
            .await;
    });

    (addr, calls)
}

fn make_unsigned_jwt(payload: Value) -> String {
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"alg":"none","typ":"JWT"}"#);
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&payload).unwrap());
    format!("{header}.{claims}.sig")
}

#[tokio::test]
async fn end_to_end_sidecar_proxy_grpc_interception() {
    let (upstream_addr, upstream_hits) = spawn_mock_upstream().await;
    let (pdp_addr, pdp_calls) = spawn_mock_pdp().await;

    let yaml = format!(
        r#"
version: "1"
upstream:
  url: "http://{upstream_addr}"
  strip_client_headers:
    - "X-Sentinel-*"
  inject_headers:
    decision: "X-Sentinel-Decision"
    policy_version: "X-Sentinel-Policy-Version"
    principal_id: "X-Sentinel-Principal-Id"
sentinel:
  transport: grpc
  endpoint: "http://{pdp_addr}"
  app_id: "app_brand_dam"
  api_key: "test-secret-key"
  timeout_ms: 2000
  cache:
    enabled: true
    ttl_seconds: 30
    max_entries: 100
jwt_verifiers:
  gateway_jwt:
    verify_signature: false
    source:
      header: "Authorization"
      strip_prefix: "Bearer "
defaults:
  tenant_id:
    sources:
      - header: X-Tenant-Id
      - query: tenant
    required: false
  principal:
    type: {{ literal: "User" }}
    id:
      sources:
        - jwt_claim: sub
          verifier: gateway_jwt
        - header: X-User-Id
      transforms:
        - trim
        - strip_prefix: "usr_"
      on_missing_status: 401
    roles:
      sources:
        - jwt_claim: realm_access.roles
          verifier: gateway_jwt
        - header: X-Roles
      transforms:
        - split: ","
        - trim
      required: false
  context:
    ip: {{ request_meta: client_ip }}
routes:
  - name: health
    methods: [GET]
    path: "/healthz"
    authz: bypass

  - name: asset_item
    methods: [GET, DELETE]
    path: "/api/v1/assets/{{asset_id}}"
    action:
      method_map:
        GET: "view"
        DELETE: "delete"
    resource:
      type: {{ literal: "Asset" }}
      id: {{ path_param: asset_id }}

  - name: asset_create
    methods: [POST]
    path: "/api/v1/assets"
    action: {{ literal: "create" }}
    resource:
      type: {{ literal: "Folder" }}
      id: {{ body_json: "$.folderId" }}
      attributes:
        classification: {{ body_json: "$.metadata.classification" }}

  - name: asset_bulk_delete
    methods: [POST]
    path: "/api/v1/assets/bulk-delete"
    batch:
      items_from: {{ body_json: "$.assetIds[*]" }}
      require: all
      action: {{ literal: "delete" }}
      resource_type: {{ literal: "Asset" }}

  - name: shadow_reports
    methods: [GET]
    path: "/api/v1/reports/{{report_id}}"
    authz: shadow
    action: {{ literal: "delete" }}
    resource:
      type: {{ literal: "Report" }}
      id: {{ path_param: report_id }}

  - name: fallback
    paths: ["/*"]
    authz: deny
"#
    );

    let cfg = parse_config_str(&yaml).expect("valid config");
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone())
        .await
        .unwrap();
    let state = Arc::new(ProxyState::new(cfg, pdp, metrics.clone()).unwrap());

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(state, proxy_listener).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{proxy_addr}");

    // 1. Bypass route (/healthz): reaches upstream without calling PDP
    let r = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(pdp_calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. Missing principal -> 401 before PDP or upstream
    let r = client
        .get(format!("{base}/api/v1/assets/doc-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(pdp_calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. DENY (bob trying DELETE) -> 403, upstream NOT touched!
    let r = client
        .delete(format!("{base}/api/v1/assets/doc-1"))
        .header("X-User-Id", "usr_bob")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(pdp_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1); // unchanged!

    // 4. ALLOW (bob trying GET + spoofed X-Sentinel-Decision stripped + verified header injected)
    let r = client
        .get(format!("{base}/api/v1/assets/doc-1?tenant=acme"))
        .header("X-User-Id", "  usr_bob  ")
        .header("X-Sentinel-Spoofed", "evil")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert_eq!(echo["headers"]["x-sentinel-decision"], "allow");
    assert_eq!(echo["headers"]["x-sentinel-policy-version"], "7");
    assert_eq!(echo["headers"]["x-sentinel-principal-id"], "bob");
    assert!(echo["headers"].get("x-sentinel-spoofed").is_none());
    assert_eq!(pdp_calls.load(Ordering::SeqCst), 2);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 5. Cache hit: identical request does NOT call PDP again!
    let r = client
        .get(format!("{base}/api/v1/assets/doc-1?tenant=acme"))
        .header("X-User-Id", "usr_bob")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(pdp_calls.load(Ordering::SeqCst), 2); // still 2!
    assert_eq!(metrics.cache_hits.load(Ordering::Relaxed), 1);

    // 6. JSON body extraction + JWT claim extraction + exact body replay to upstream
    let jwt = make_unsigned_jwt(json!({
        "sub": "alice",
        "realm_access": { "roles": ["editor", "reviewer"] }
    }));
    let payload = r#"{"folderId":"fld-42","metadata":{"classification":"confidential"}}"#;
    let r = client
        .post(format!("{base}/api/v1/assets"))
        .header("Authorization", format!("Bearer {jwt}"))
        .header("Content-Type", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert_eq!(echo["body"], payload); // untouched body delivered to upstream!
    assert_eq!(echo["headers"]["x-sentinel-principal-id"], "alice");

    // 7. Batch route (CheckCanBatch): all allowed -> 200; one locked -> 403
    let r = client
        .post(format!("{base}/api/v1/assets/bulk-delete"))
        .header("Authorization", format!("Bearer {jwt}"))
        .body(r#"{"assetIds":["a1","a2"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let hits_before_batch_deny = upstream_hits.load(Ordering::SeqCst);
    let r = client
        .post(format!("{base}/api/v1/assets/bulk-delete"))
        .header("Authorization", format!("Bearer {jwt}"))
        .body(r#"{"assetIds":["a1","locked-99"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_batch_deny);

    // 8. Shadow mode: bob denied by PDP, but proxy forwards with X-Sentinel-Decision: shadow-deny
    let r = client
        .get(format!("{base}/api/v1/reports/r-1"))
        .header("X-User-Id", "bob")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert_eq!(echo["headers"]["x-sentinel-decision"], "shadow-deny");
    assert_eq!(metrics.requests_shadow_denied.load(Ordering::Relaxed), 1);

    // 9. Fallback deny route
    let r = client
        .get(format!("{base}/unknown/path"))
        .header("X-User-Id", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn http_pdp_fallback_and_form_cookie_template_and_body_limit() {
    let (upstream_addr, upstream_hits) = spawn_mock_upstream().await;

    // Spin up a tiny mock HTTP Sentinel PDP endpoint
    let pdp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pdp_addr = pdp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = pdp_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let allowed = parsed["principal"]["id"] == "charlie"
                        && parsed["resource"]["id"] == "acme:form-doc-7";
                    let resp_json = json!({
                        "allowed": allowed,
                        "decision": if allowed { "Allow" } else { "Deny" },
                        "policyVersion": 3,
                        "determiningPolicies": ["http-pol"],
                        "errors": [],
                        "evaluationDurationMs": 0.5,
                        "policyId": "default"
                    });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&resp_json).unwrap())))
                            .unwrap(),
                    )
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
server:
  max_body_bytes: 64
upstream:
  url: "http://{upstream_addr}"
sentinel:
  transport: http
  endpoint: "http://{pdp_addr}"
  app_id: "app_form_test"
  api_key: "http-key"
defaults:
  principal:
    type: {{ literal: "User" }}
    id:
      sources:
        - cookie: session_user
      transforms:
        - regex_extract: {{ pattern: "^uid:([a-z]+)$", group: 1 }}
routes:
  - name: form_submit
    methods: [POST]
    path: "/submit"
    action: {{ literal: "submit" }}
    resource:
      type: {{ literal: "Document" }}
      id:
        template: "${{tenant}}:${{doc}}"
        vars:
          tenant: {{ query: tenant }}
          doc: {{ body_form: doc_id }}
"#
    );

    let cfg = parse_config_str(&yaml).expect("valid http config");
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone())
        .await
        .unwrap();
    let state = Arc::new(ProxyState::new(cfg, pdp, metrics).unwrap());

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(state, proxy_listener).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{proxy_addr}");

    // 1. Cookie + regex_extract + query + body_form + template -> ALLOW via HTTP PDP
    let r = client
        .post(format!("{base}/submit?tenant=acme"))
        .header("Cookie", "other=1; session_user=uid:charlie")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("doc_id=form-doc-7")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. Oversized body (> 64 bytes) -> 413 Payload Too Large before PDP or upstream
    let big_body = "doc_id=".to_string() + &"x".repeat(100);
    let r = client
        .post(format!("{base}/submit?tenant=acme"))
        .header("Cookie", "session_user=uid:charlie")
        .body(big_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn optional_upstream_defaults_and_port_shorthand() {
    let base_yaml = r#"
version: "1"
sentinel:
  endpoint: "http://127.0.0.1:8081"
  app_id: "app_test"
routes:
  - name: health
    path: "/healthz"
    authz: bypass
"#;
    let cfg = parse_config_str(base_yaml).expect("config without upstream block is valid");
    assert_eq!(cfg.upstream.resolved_url(), "http://127.0.0.1:8080");

    let port_yaml = format!("{base_yaml}\nupstream:\n  port: 3000\n");
    let cfg = parse_config_str(&port_yaml).expect("config with upstream.port is valid");
    assert_eq!(cfg.upstream.resolved_url(), "http://127.0.0.1:3000");

    let url_yaml = format!("{base_yaml}\nupstream:\n  url: \"http://my-api:9000\"\n");
    let cfg = parse_config_str(&url_yaml).expect("config with upstream.url is valid");
    assert_eq!(cfg.upstream.resolved_url(), "http://my-api:9000");
}

#[tokio::test]
async fn env_var_extractor_source_and_fallback() {
    use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
    use sentinel_proxy::extractor::{AuthzPlan, ExtractionEngine, IncomingRequestContext};
    use std::collections::HashMap;

    std::env::set_var("SENTINEL_TEST_TENANT", "  acme-prod  ");
    std::env::set_var("SENTINEL_TEST_ROLES", "Viewer, Editor");

    let yaml = r#"
version: "1"
sentinel:
  endpoint: "http://127.0.0.1:8081"
  app_id: "app_env_test"
defaults:
  tenant_id:
    sources:
      - header: X-Tenant-Id
      - env: SENTINEL_TEST_TENANT
    transforms: [trim]
  principal:
    type: { literal: "User" }
    id: { header: X-User-Id }
    roles:
      sources:
        - env: SENTINEL_TEST_ROLES
      transforms: [{ split: "," }, trim]
routes:
  - name: item
    methods: [GET]
    path: "/items/{id}"
    action: { literal: "View" }
    resource:
      type: { literal: "Item" }
      id: { path_param: id }
      attributes:
        region: { env: SENTINEL_TEST_UNSET_VAR }
"#;

    let cfg = parse_config_str(yaml).expect("valid env extractor config");
    let jwt_reg = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers).unwrap());
    let engine = ExtractionEngine::new(jwt_reg);

    let mut path_params = HashMap::new();
    path_params.insert("id".to_string(), "item-1".to_string());
    let mut headers = HashMap::new();
    headers.insert("x-user-id".to_string(), "alice".to_string());

    let mut req = IncomingRequestContext::new(
        "GET".to_string(),
        "/items/item-1".to_string(),
        None,
        None,
        "127.0.0.1".to_string(),
        path_params,
        headers,
        None,
    );

    let plan = engine
        .build_plan(&cfg, &cfg.routes[0], &mut req)
        .await
        .expect("plan built");

    match plan {
        AuthzPlan::Single(input) => {
            assert_eq!(input.tenant_id.as_deref(), Some("acme-prod"));
            assert_eq!(input.principal.roles, vec!["Viewer", "Editor"]);
            assert!(!input.resource.attributes.contains_key("region"));
        }
        other => panic!("expected Single plan, got {other:?}"),
    }

    std::env::remove_var("SENTINEL_TEST_TENANT");
    std::env::remove_var("SENTINEL_TEST_ROLES");
}

#[tokio::test]
async fn security_hardening_regression_suite() {
    use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
    use sentinel_proxy::proxy::is_safe_request_path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Path safety checks
    assert!(is_safe_request_path("/api/v1/assets/hero-banner"));
    assert!(!is_safe_request_path("/public/../api/v1/assets/secret"));
    assert!(!is_safe_request_path("/public/%2e%2e/api/v1/assets/secret"));
    assert!(!is_safe_request_path("/api/v1/assets%2fsecret"));
    assert!(!is_safe_request_path("//api/v1/assets/1"));
    assert!(!is_safe_request_path("/api/v1/assets/./1"));
    assert!(!is_safe_request_path("/api/v1/assets/%00"));

    // 2. Non-HTTPS jwks_uri rejected by default, allowed only with allow_insecure_http: true
    let insecure_jwks_yaml = r#"
version: "1"
sentinel:
  endpoint: "http://127.0.0.1:8081"
  app_id: "app_sec"
jwt_verifiers:
  idp:
    jwks_uri: "http://idp.example.com/jwks.json"
routes:
  - name: health
    path: "/healthz"
    authz: bypass
"#;
    assert!(
        parse_config_str(insecure_jwks_yaml).is_err(),
        "http:// jwks_uri must be rejected by default"
    );

    let dev_jwks_yaml = insecure_jwks_yaml.replace(
        "jwks_uri: \"http://idp.example.com/jwks.json\"",
        "jwks_uri: \"http://idp.example.com/jwks.json\"\n    allow_insecure_http: true",
    );
    let dev_cfg = parse_config_str(&dev_jwks_yaml).expect("allowed with allow_insecure_http");

    // 3. JWT symmetric algorithm (HS256) rejected before JWKS fetch
    let reg = JwtVerifierRegistry::new(&dev_cfg.jwt_verifiers).unwrap();
    let verifier = reg.get("idp").unwrap();
    let hs256_hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let hs256_body = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"sub":"attacker","exp":9999999999}"#);
    let hs256_token = format!("{hs256_hdr}.{hs256_body}.fakesig");
    let err = verifier.verify_and_decode(&hs256_token).await.unwrap_err();
    assert!(
        err.to_string().contains("not allowed"),
        "expected HS256 rejection, got: {err}"
    );

    // 4. Live proxy security checks: path traversal, duplicate Authorization,
    //    auto-stripping inject_headers on bypass, Connection hop-by-hop stripping,
    //    app_id path injection, and request_timeout_ms -> 504
    let (upstream_addr, upstream_hits) = spawn_mock_upstream().await;
    let (pdp_addr, _pdp_calls) = spawn_mock_pdp().await;

    let yaml = format!(
        r#"
version: "1"
server:
  request_timeout_ms: 2000
  trust_forwarded_headers: false
upstream:
  url: "http://{upstream_addr}"
  strip_client_headers: []
  inject_headers:
    principal_id: "X-Auth-User"
sentinel:
  transport: grpc
  endpoint: "http://{pdp_addr}"
  api_key: "test-secret-key"
defaults:
  app_id:
    sources:
      - header: X-App-Id
      - literal: "app_brand_dam"
  principal:
    type: {{ literal: "User" }}
    id: {{ header: X-User-Id }}
routes:
  - name: public
    methods: [GET]
    paths: ["/public/*"]
    authz: bypass
  - name: assets
    methods: [GET]
    path: "/api/v1/assets/{{id}}"
    action: {{ literal: "view" }}
    resource:
      type: {{ literal: "Asset" }}
      id: {{ path_param: id }}
"#
    );

    let cfg = parse_config_str(&yaml).unwrap();
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone()).await.unwrap();
    let state = Arc::new(ProxyState::new(cfg, pdp, metrics).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(state, listener).await;
    });

    // 4a. Raw TCP request with `/public/../api/v1/assets/secret` -> 400 Bad Request, 0 upstream hits
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(b"GET /public/../api/v1/assets/secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(resp_str.starts_with("HTTP/1.1 400"), "expected 400, got: {resp_str}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 4b. Duplicate Authorization headers -> 400 Bad Request
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(b"GET /api/v1/assets/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(resp_str.starts_with("HTTP/1.1 400"), "expected 400 for duplicate auth, got: {resp_str}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // 4c. Auto-stripping inject_headers (X-Auth-User) on bypass route + Connection-nominated header stripping
    let client = reqwest::Client::new();
    let r = client
        .get(format!("http://{proxy_addr}/public/logo.png"))
        .header("X-Auth-User", "spoofed-admin")
        .header("Connection", "X-Hop-Secret")
        .header("X-Hop-Secret", "should-be-stripped")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert!(
        echo["headers"].get("x-auth-user").is_none(),
        "configured inject_headers must be auto-stripped even on bypass routes"
    );
    assert!(
        echo["headers"].get("x-hop-secret").is_none(),
        "Connection-nominated hop-by-hop header must be stripped"
    );

    // 4d. app_id path traversal (`../admin`) rejected with 400 before PDP
    let r = client
        .get(format!("http://{proxy_addr}/api/v1/assets/1"))
        .header("X-User-Id", "alice")
        .header("X-App-Id", "../admin")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // 4e. Slow upstream hits server.request_timeout_ms -> 504 Gateway Timeout
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((_sock, _)) = slow_listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let timeout_yaml = format!(
        r#"
version: "1"
server:
  request_timeout_ms: 150
upstream:
  url: "http://{slow_addr}"
sentinel:
  transport: grpc
  endpoint: "http://{pdp_addr}"
  app_id: "app_brand_dam"
  api_key: "test-secret-key"
routes:
  - name: slow
    path: "/slow"
    authz: bypass
"#
    );
    let t_cfg = parse_config_str(&timeout_yaml).unwrap();
    let t_metrics = Arc::new(ProxyMetrics::default());
    let t_pdp = build_pdp_client(&t_cfg.sentinel, t_metrics.clone()).await.unwrap();
    let t_state = Arc::new(ProxyState::new(t_cfg, t_pdp, t_metrics).unwrap());
    let t_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t_proxy_addr = t_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(t_state, t_listener).await;
    });
    let r = client
        .get(format!("http://{t_proxy_addr}/slow"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 504);
}

#[tokio::test]
async fn hot_reload_and_cli_doctor_test_suite_and_openapi_init() {
    use arc_swap::ArcSwap;
    use sentinel_proxy::cli::openapi::{run_init_from_openapi, InitOptions};
    use sentinel_proxy::cli::{run_doctor, run_test_suite};
    use sentinel_proxy::config::reload::reload_once;
    use sentinel_proxy::proxy::run_proxy_server_hot;
    use std::path::PathBuf;

    let (upstream_addr, _hits) = spawn_mock_upstream().await;
    let (pdp_addr, _calls) = spawn_mock_pdp().await;

    let tmp_dir = std::env::temp_dir().join(format!("sentinel_proxy_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("proxy.yaml");

    let v1_yaml = format!(
        r#"
version: "1"
upstream:
  url: "http://{upstream_addr}"
sentinel:
  transport: grpc
  endpoint: "http://{pdp_addr}"
  app_id: "app_brand_dam"
  api_key: "test-secret-key"
routes:
  - name: fallback
    paths: ["/*"]
    authz: deny
"#
    );
    std::fs::write(&cfg_path, &v1_yaml).unwrap();

    let cfg = parse_config_str(&v1_yaml).unwrap();
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone()).await.unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        ProxyState::new(cfg, pdp, metrics.clone()).unwrap(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let holder_srv = holder.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server_hot(holder_srv, listener).await;
    });

    let client = reqwest::Client::new();

    // Before reload: /v2/ping hits fallback_deny -> 403
    let r = client.get(format!("http://{addr}/v2/ping")).send().await.unwrap();
    assert_eq!(r.status(), 403);

    // Hot-reload v2 adding /v2/ping bypass -> 200 immediately with zero downtime!
    let v2_yaml = format!(
        r#"
version: "1"
upstream:
  url: "http://{upstream_addr}"
sentinel:
  transport: grpc
  endpoint: "http://{pdp_addr}"
  app_id: "app_brand_dam"
  api_key: "test-secret-key"
routes:
  - name: ping
    methods: [GET]
    path: "/v2/ping"
    authz: bypass
  - name: fallback
    paths: ["/*"]
    authz: deny
"#
    );
    std::fs::write(&cfg_path, &v2_yaml).unwrap();
    assert!(reload_once(&cfg_path, &holder, &metrics).await);
    assert_eq!(metrics.config_reloads_ok.load(Ordering::Relaxed), 1);

    let r = client.get(format!("http://{addr}/v2/ping")).send().await.unwrap();
    assert_eq!(r.status(), 200);

    // Hot-reload invalid YAML -> rejected cleanly, v2 remains active!
    std::fs::write(&cfg_path, "version: '999'\ninvalid: [yaml").unwrap();
    assert!(!reload_once(&cfg_path, &holder, &metrics).await);
    assert_eq!(metrics.config_reloads_err.load(Ordering::Relaxed), 1);
    let r = client.get(format!("http://{addr}/v2/ping")).send().await.unwrap();
    assert_eq!(r.status(), 200);

    // Doctor CLI check against live mock upstream + live mock PDP
    std::fs::write(&cfg_path, &v2_yaml).unwrap();
    run_doctor(&cfg_path).await.expect("doctor should pass");

    // Test-suite CLI check against examples/sentinel-proxy.yaml + examples/test-suite.yaml
    let (passed, failed) = run_test_suite(
        &PathBuf::from("examples/sentinel-proxy.yaml"),
        &PathBuf::from("examples/test-suite.yaml"),
    )
    .await
    .expect("example test suite should pass");
    assert_eq!(failed, 0);
    assert!(passed >= 6);

    // OpenAPI init CLI check -> generated YAML must self-validate cleanly
    let openapi_path = tmp_dir.join("openapi.json");
    let openapi_json = json!({
        "openapi": "3.0.3",
        "info": { "title": "Orders API", "version": "1.0.0" },
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            }
        },
        "paths": {
            "/healthz": { "get": { "summary": "Health" } },
            "/api/v1/orders": { "get": {}, "post": {} },
            "/api/v1/orders/{order_id}": { "get": {}, "put": {}, "delete": {} }
        }
    });
    std::fs::write(&openapi_path, serde_json::to_string_pretty(&openapi_json).unwrap()).unwrap();
    let generated_yaml = run_init_from_openapi(InitOptions {
        from_openapi: openapi_path.to_string_lossy().to_string(),
        app_id: "app_orders".to_string(),
        upstream_port: 3000,
        output: None,
    })
    .await
    .expect("openapi init should succeed");
    let parsed_gen = parse_config_str(&generated_yaml).expect("generated YAML must validate");
    assert_eq!(parsed_gen.upstream.resolved_url(), "http://127.0.0.1:3000");
    assert!(parsed_gen.jwt_verifiers.contains_key("oidc_jwt"));
    assert!(parsed_gen.routes.len() >= 4);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn embedded_cedar_edge_mode_in_process_evaluation() {
    let (upstream_addr, upstream_hits) = spawn_mock_upstream().await;

    let yaml = format!(
        r#"
version: "1"
upstream:
  url: "http://{upstream_addr}"
sentinel:
  mode: embedded
  endpoint: "http://127.0.0.1:1"   # unused in static embedded mode -> proves zero network calls!
  app_id: "app_edge_dam"
  embedded:
    static_namespace: "EdgeDam"
    static_policies: |
      permit (
        principal in EdgeDam::Role::"Viewer",
        action == EdgeDam::Action::"View",
        resource is EdgeDam::Asset
      );
      forbid (
        principal,
        action == EdgeDam::Action::"View",
        resource is EdgeDam::Asset
      ) when {{ resource.isArchived == true }};
    static_entities_json: |
      [
        {{ "entityType": "Asset", "entityId": "public-1", "attributes": {{ "isArchived": false }} }},
        {{ "entityType": "Asset", "entityId": "old-2", "attributes": {{ "isArchived": true }} }}
      ]
defaults:
  principal:
    type: {{ literal: "User" }}
    id: {{ header: X-User-Id }}
    roles:
      sources:
        - header: X-User-Roles
      transforms: [{{ split: "," }}, trim]
      required: false
routes:
  - name: asset_view
    methods: [GET]
    path: "/api/v1/assets/{{id}}"
    action: {{ literal: "View" }}
    resource:
      type: {{ literal: "Asset" }}
      id: {{ path_param: id }}
"#
    );

    let cfg = parse_config_str(&yaml).expect("valid embedded cedar config");
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone())
        .await
        .expect("embedded cedar pdp initialized");
    let state = Arc::new(ProxyState::new(cfg, pdp, metrics).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(state, listener).await;
    });

    let client = reqwest::Client::new();

    // 1. Viewer on active asset -> ALLOW (evaluated locally in-process!)
    let r = client
        .get(format!("http://{addr}/api/v1/assets/public-1"))
        .header("X-User-Id", "bob")
        .header("X-User-Roles", "Viewer")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. Viewer on archived asset -> FORBID -> 403, upstream untouched!
    let r = client
        .get(format!("http://{addr}/api/v1/assets/old-2"))
        .header("X-User-Id", "bob")
        .header("X-User-Roles", "Viewer")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. User without Viewer role -> DENY -> 403, upstream untouched!
    let r = client
        .get(format!("http://{addr}/api/v1/assets/public-1"))
        .header("X-User-Id", "charlie")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
}
