pub mod openapi;

use crate::config::load_config;
use crate::config::model::RouteAuthzMode;
use crate::extractor::jwt::JwtVerifierRegistry;
use crate::extractor::{AuthzPlan, ExtractionEngine, IncomingRequestContext};
use crate::proxy::is_safe_request_path;
use crate::routing::RouteMatcher;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use url::Url;

#[derive(Debug, Deserialize)]
pub struct TestSuiteFile {
    pub tests: Vec<TestCase>,
}

#[derive(Debug, Deserialize)]
pub struct TestCase {
    pub name: String,
    #[serde(default = "default_get")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
    #[serde(default = "default_client_ip")]
    pub client_ip: String,
    pub expect: ExpectedOutcome,
}

fn default_get() -> String {
    "GET".to_string()
}
fn default_client_ip() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Deserialize)]
pub struct ExpectedOutcome {
    pub route: Option<String>,
    pub authz_mode: Option<RouteAuthzMode>,
    pub plan: Option<String>,
    pub error_status: Option<u16>,
    pub app_id: Option<String>,
    pub tenant_id: Option<String>,
    pub principal_type: Option<String>,
    pub principal_id: Option<String>,
    pub principal_roles: Option<Vec<String>>,
    pub action: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub batch_count: Option<usize>,
}

/// Run a declarative YAML test suite against a sentinel-proxy config.
/// Returns (passed, failed) counts and errors if any assertion fails.
pub async fn run_test_suite(config_path: &Path, suite_path: &Path) -> Result<(usize, usize)> {
    let cfg = load_config(config_path)?;
    let raw_suite = std::fs::read_to_string(suite_path)
        .with_context(|| format!("Failed to read test suite: {}", suite_path.display()))?;
    let suite: TestSuiteFile =
        serde_yaml_ng::from_str(&raw_suite).context("Failed to parse YAML test suite")?;

    let router = RouteMatcher::compile(&cfg.routes)?;
    let jwt_registry = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers)?);
    let extractor = ExtractionEngine::from_config(&cfg, jwt_registry);

    let mut passed = 0usize;
    let mut failed = 0usize;

    for tc in &suite.tests {
        let mut errors = Vec::new();
        let (pure_path, query) = match tc.path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q)),
            None => (tc.path.clone(), None),
        };

        if !is_safe_request_path(&pure_path) {
            if tc.expect.error_status == Some(400) {
                passed += 1;
                println!("[PASS] {} (rejected unsafe path with 400)", tc.name);
            } else {
                failed += 1;
                println!(
                    "[FAIL] {}: unsafe path rejected with 400 (expected {:?})",
                    tc.name, tc.expect.error_status
                );
            }
            continue;
        }

        let Some(matched) = router.match_request(&tc.method, &pure_path) else {
            if tc.expect.error_status == Some(403) && tc.expect.route.is_none() {
                passed += 1;
                println!("[PASS] {} (unmatched route fail-closed 403)", tc.name);
            } else {
                failed += 1;
                println!(
                    "[FAIL] {}: no route matched {} {}",
                    tc.name, tc.method, pure_path
                );
            }
            continue;
        };

        let route = &cfg.routes[matched.route_index];
        if let Some(exp_route) = &tc.expect.route {
            if &route.name != exp_route {
                errors.push(format!("route: expected '{exp_route}', got '{}'", route.name));
            }
        }
        if let Some(exp_mode) = tc.expect.authz_mode {
            if route.authz != exp_mode {
                errors.push(format!(
                    "authz_mode: expected '{exp_mode:?}', got '{:?}'",
                    route.authz
                ));
            }
        }

        let hdr_map: HashMap<String, String> = tc
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let mut req_ctx = IncomingRequestContext::new(
            tc.method.clone(),
            pure_path,
            query,
            hdr_map.get("host").cloned(),
            tc.client_ip.clone(),
            matched.path_params,
            hdr_map,
            tc.body.as_ref().map(|b| b.as_bytes().to_vec()),
        );

        match extractor.build_plan(&cfg, route, &mut req_ctx).await {
            Ok(plan) => {
                if let Some(exp_err) = tc.expect.error_status {
                    errors.push(format!(
                        "expected extraction error status {exp_err}, but extraction succeeded"
                    ));
                }
                let actual_plan_name = match &plan {
                    AuthzPlan::Bypass => "bypass",
                    AuthzPlan::Deny { .. } => "deny",
                    AuthzPlan::Single(_) => "single",
                    AuthzPlan::Batch(_) => "batch",
                };
                if let Some(exp_plan) = &tc.expect.plan {
                    if actual_plan_name != exp_plan {
                        errors.push(format!(
                            "plan: expected '{exp_plan}', got '{actual_plan_name}'"
                        ));
                    }
                }
                match &plan {
                    AuthzPlan::Single(i) => {
                        check_opt(&mut errors, "app_id", &tc.expect.app_id, &i.app_id);
                        if let Some(exp_t) = &tc.expect.tenant_id {
                            if i.tenant_id.as_deref() != Some(exp_t.as_str()) {
                                errors.push(format!(
                                    "tenant_id: expected '{exp_t}', got '{:?}'",
                                    i.tenant_id
                                ));
                            }
                        }
                        check_opt(
                            &mut errors,
                            "principal.type",
                            &tc.expect.principal_type,
                            &i.principal.entity_type,
                        );
                        check_opt(
                            &mut errors,
                            "principal.id",
                            &tc.expect.principal_id,
                            &i.principal.id,
                        );
                        if let Some(exp_roles) = &tc.expect.principal_roles {
                            if &i.principal.roles != exp_roles {
                                errors.push(format!(
                                    "principal.roles: expected {exp_roles:?}, got {:?}",
                                    i.principal.roles
                                ));
                            }
                        }
                        check_opt(&mut errors, "action", &tc.expect.action, &i.action);
                        check_opt(
                            &mut errors,
                            "resource.type",
                            &tc.expect.resource_type,
                            &i.resource.entity_type,
                        );
                        check_opt(
                            &mut errors,
                            "resource.id",
                            &tc.expect.resource_id,
                            &i.resource.id,
                        );
                    }
                    AuthzPlan::Batch(b) => {
                        check_opt(&mut errors, "app_id", &tc.expect.app_id, &b.app_id);
                        check_opt(
                            &mut errors,
                            "principal.id",
                            &tc.expect.principal_id,
                            &b.principal.id,
                        );
                        if let Some(exp_cnt) = tc.expect.batch_count {
                            if b.items.len() != exp_cnt {
                                errors.push(format!(
                                    "batch_count: expected {exp_cnt}, got {}",
                                    b.items.len()
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(err) => {
                let actual_status = err.status_code();
                match tc.expect.error_status {
                    Some(exp_status) if exp_status == actual_status => {}
                    Some(exp_status) => errors.push(format!(
                        "error_status: expected {exp_status}, got {actual_status} ({err})"
                    )),
                    None => errors.push(format!("unexpected extraction error ({actual_status}): {err}")),
                }
            }
        }

        if errors.is_empty() {
            passed += 1;
            println!("[PASS] {}", tc.name);
        } else {
            failed += 1;
            println!("[FAIL] {}:", tc.name);
            for e in errors {
                println!("       - {e}");
            }
        }
    }

    println!("\nTest suite summary: {passed} passed, {failed} failed");
    if failed > 0 {
        bail!("{failed} test case(s) failed");
    }
    Ok((passed, failed))
}

fn check_opt(errors: &mut Vec<String>, label: &str, expected: &Option<String>, actual: &str) {
    if let Some(exp) = expected {
        if actual != exp {
            errors.push(format!("{label}: expected '{exp}', got '{actual}'"));
        }
    }
}

/// Pre-flight diagnostics for config, upstream, Sentinel PDP, JWKS endpoints, and OTLP collector.
pub async fn run_doctor(config_path: &Path) -> Result<()> {
    let mut failures = 0usize;

    let cfg = match load_config(config_path) {
        Ok(c) => {
            println!(
                "[PASS] Config YAML valid ({} routes, transport={:?})",
                c.routes.len(),
                c.sentinel.transport
            );
            c
        }
        Err(e) => {
            println!("[FAIL] Config YAML invalid: {e}");
            bail!("Doctor failed on config validation");
        }
    };

    // 1. Check upstream TCP reachability
    let upstream_url = cfg.upstream.resolved_url();
    match tcp_probe_url(&upstream_url, Duration::from_secs(2)).await {
        Ok(ms) => println!("[PASS] Upstream reachable: {upstream_url} ({ms:.1} ms)"),
        Err(e) => {
            failures += 1;
            println!("[FAIL] Upstream unreachable ({upstream_url}): {e}");
        }
    }

    // 2. Check Sentinel PDP TCP reachability
    match tcp_probe_url(&cfg.sentinel.endpoint, Duration::from_secs(2)).await {
        Ok(ms) => println!(
            "[PASS] Sentinel PDP ({:?}) reachable: {} ({ms:.1} ms)",
            cfg.sentinel.transport, cfg.sentinel.endpoint
        ),
        Err(e) => {
            failures += 1;
            println!(
                "[FAIL] Sentinel PDP ({:?}) unreachable ({}): {e}",
                cfg.sentinel.transport, cfg.sentinel.endpoint
            );
        }
    }

    // 3. Warn if API key is empty
    if cfg.sentinel.api_key.as_deref().unwrap_or("").is_empty() {
        println!("[WARN] sentinel.api_key is empty (ensure SENTINEL_API_KEY is set in production)");
    } else {
        println!("[PASS] sentinel.api_key is configured");
    }

    // 4. Check JWKS endpoints if configured
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    for (name, v) in &cfg.jwt_verifiers {
        if let Some(uri) = &v.jwks_uri {
            let t0 = Instant::now();
            match http.get(uri).send().await {
                Ok(resp) if resp.status().is_success() => {
                    println!(
                        "[PASS] JWKS verifier '{name}' reachable: {uri} ({:.1} ms)",
                        t0.elapsed().as_secs_f64() * 1000.0
                    );
                }
                Ok(resp) => {
                    failures += 1;
                    println!(
                        "[FAIL] JWKS verifier '{name}' returned HTTP {}: {uri}",
                        resp.status()
                    );
                }
                Err(e) => {
                    failures += 1;
                    println!("[FAIL] JWKS verifier '{name}' unreachable ({uri}): {e}");
                }
            }
        }
    }

    // 5. Check OTLP collector if enabled
    if cfg.telemetry.otel.enabled {
        let ep = cfg
            .telemetry
            .otel
            .otlp_endpoint
            .as_deref()
            .unwrap_or("http://127.0.0.1:4317");
        match tcp_probe_url(ep, Duration::from_secs(2)).await {
            Ok(ms) => println!("[PASS] OTLP collector reachable: {ep} ({ms:.1} ms)"),
            Err(e) => {
                println!("[WARN] OTLP collector unreachable ({ep}): {e}");
            }
        }
    }

    if failures > 0 {
        bail!("Doctor found {failures} failing check(s)");
    }
    println!("\nAll required pre-flight checks passed.");
    Ok(())
}

async fn tcp_probe_url(raw_url: &str, timeout: Duration) -> Result<f64> {
    let url = Url::parse(raw_url)?;
    let host = url.host_str().context("URL has no host")?;
    let port = url
        .port_or_known_default()
        .context("URL has no port or known scheme default")?;
    let addr = format!("{host}:{port}");
    let t0 = Instant::now();
    tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .context("TCP connect timed out")?
        .with_context(|| format!("TCP connect to {addr} failed"))?;
    Ok(t0.elapsed().as_secs_f64() * 1000.0)
}
