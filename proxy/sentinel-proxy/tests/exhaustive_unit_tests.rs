use sentinel_proxy::config::model::RouteConfig;
use sentinel_proxy::config::{expand_env_vars, parse_config_str, route_requires_body};
use sentinel_proxy::proxy::run_admin_server;
use sentinel_proxy::routing::RouteMatcher;
use sentinel_proxy::telemetry::{ensure_traceparent, ProxyMetrics};
use std::sync::Arc;
use tokio::net::TcpListener;

// ============================================================================
// 1. Config Validator Negative Matrix (12 distinct failure modes)
// ============================================================================
#[test]
fn config_rejects_unsupported_version() {
    let y = r#"
version: "2"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
routes: [{ name: h, path: "/healthz", authz: bypass }]
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_empty_routes() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
routes: []
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_duplicate_route_names() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
routes:
  - { name: dup, path: "/a", authz: bypass }
  - { name: dup, path: "/b", authz: bypass }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_route_path_without_leading_slash() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
routes: [{ name: bad, path: "no-slash", authz: bypass }]
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_unknown_jwt_verifier() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal:
    type: { literal: "User" }
    id: { jwt_claim: sub, verifier: does_not_exist }
routes:
  - name: r1
    path: "/items/{id}"
    action: { literal: "View" }
    resource: { type: { literal: "Item" }, id: { path_param: id } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_invalid_jsonpath_expression() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal: { type: { literal: "User" }, id: { header: X-User-Id } }
routes:
  - name: r1
    path: "/items"
    action: { literal: "Create" }
    resource: { type: { literal: "Item" }, id: { body_json: "$[invalid[[[" } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_invalid_regex_extract_pattern() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal:
    type: { literal: "User" }
    id:
      sources: [{ header: X-User-Id }]
      transforms: [{ regex_extract: { pattern: "(unclosed-group", group: 1 } }]
routes:
  - name: r1
    path: "/items/{id}"
    action: { literal: "View" }
    resource: { type: { literal: "Item" }, id: { path_param: id } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_missing_action_on_protected_route() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal: { type: { literal: "User" }, id: { header: X-User-Id } }
routes:
  - name: r1
    path: "/items/{id}"
    resource: { type: { literal: "Item" }, id: { path_param: id } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_missing_resource_id_on_protected_route() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal: { type: { literal: "User" }, id: { header: X-User-Id } }
routes:
  - name: r1
    path: "/items/{id}"
    action: { literal: "View" }
    resource: { type: { literal: "Item" } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_empty_env_source_name() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal: { type: { literal: "User" }, id: { env: "   " } }
routes:
  - name: r1
    path: "/items/{id}"
    action: { literal: "View" }
    resource: { type: { literal: "Item" }, id: { path_param: id } }
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_invalid_static_app_id() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "../evil" }
routes: [{ name: h, path: "/healthz", authz: bypass }]
"#;
    assert!(parse_config_str(y).is_err());
}

#[test]
fn config_rejects_invalid_upstream_url() {
    let y = r#"
version: "1"
upstream: { url: "not-a-url" }
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
routes: [{ name: h, path: "/healthz", authz: bypass }]
"#;
    assert!(parse_config_str(y).is_err());
}

// ============================================================================
// 2. route_requires_body Detection (Zero-Copy Streaming vs Buffered)
// ============================================================================
#[test]
fn route_requires_body_detects_body_extractors_accurately() {
    let y = r#"
version: "1"
sentinel: { endpoint: "http://127.0.0.1:8081", app_id: "app_a" }
defaults:
  principal: { type: { literal: "User" }, id: { header: X-User-Id } }
routes:
  - name: no_body
    methods: [GET]
    path: "/items/{id}"
    action: { literal: "View" }
    resource: { type: { literal: "Item" }, id: { path_param: id } }
  - name: with_json_body
    methods: [POST]
    path: "/items"
    action: { literal: "Create" }
    resource: { type: { literal: "Item" }, id: { body_json: "$.id" } }
  - name: with_template_form_body
    methods: [POST]
    path: "/form"
    action: { literal: "Submit" }
    resource:
      type: { literal: "Form" }
      id:
        template: "${t}:${id}"
        vars:
          t: { query: tenant }
          id: { body_form: form_id }
"#;
    let cfg = parse_config_str(y).unwrap();
    assert!(!route_requires_body(&cfg, &cfg.routes[0]));
    assert!(route_requires_body(&cfg, &cfg.routes[1]));
    assert!(route_requires_body(&cfg, &cfg.routes[2]));
}

// ============================================================================
// 3. Env Expansion & Template Preservation Matrix
// ============================================================================
#[test]
fn expand_env_vars_handles_defaults_and_preserves_lowercase_templates() {
    std::env::set_var("SENTINEL_UNIT_TEST_VAR", "from-env");
    assert_eq!(expand_env_vars("${SENTINEL_UNIT_TEST_VAR}"), "from-env");
    assert_eq!(expand_env_vars("${SENTINEL_UNIT_TEST_VAR:-fallback}"), "from-env");
    assert_eq!(expand_env_vars("${SENTINEL_UNSET_UNIT_VAR:-fallback}"), "fallback");
    assert_eq!(expand_env_vars("${SENTINEL_UNSET_UNIT_VAR}"), "");
    // Lowercase template placeholders MUST NOT be touched by env expansion
    assert_eq!(expand_env_vars("${tenant}:${doc_id}"), "${tenant}:${doc_id}");
    std::env::remove_var("SENTINEL_UNIT_TEST_VAR");
}

// ============================================================================
// 4. RouteMatcher Multi-Param, Method & Wildcard Precedence
// ============================================================================
#[test]
fn route_matcher_captures_multi_params_methods_and_wildcards() {
    let routes: Vec<RouteConfig> = serde_yaml_ng::from_str(
        r#"
- name: exact_special
  methods: [POST]
  path: "/api/v1/assets/bulk-delete"
  authz: bypass
- name: multi_param
  methods: [GET, PUT]
  path: "/orgs/{org}/projects/{proj}/docs/{doc}"
  authz: bypass
- name: public_wildcard
  methods: [GET]
  paths: ["/public/*"]
  authz: bypass
- name: catchall
  paths: ["/*"]
  authz: deny
"#,
    )
    .unwrap();

    let matcher = RouteMatcher::compile(&routes).unwrap();

    // Exact static path matched
    let m1 = matcher.match_request("POST", "/api/v1/assets/bulk-delete").unwrap();
    assert_eq!(m1.route_index, 0);

    // Multi-param extraction
    let m2 = matcher.match_request("put", "/orgs/acme/projects/p1/docs/d9").unwrap();
    assert_eq!(m2.route_index, 1);
    assert_eq!(m2.path_params.get("org").map(String::as_str), Some("acme"));
    assert_eq!(m2.path_params.get("proj").map(String::as_str), Some("p1"));
    assert_eq!(m2.path_params.get("doc").map(String::as_str), Some("d9"));

    // Wrong method falls through to catchall
    let m3 = matcher.match_request("DELETE", "/orgs/acme/projects/p1/docs/d9").unwrap();
    assert_eq!(m3.route_index, 3);

    // Wildcard matches nested path and exact prefix
    assert_eq!(matcher.match_request("GET", "/public/img/logo.png").unwrap().route_index, 2);
    assert_eq!(matcher.match_request("GET", "/public").unwrap().route_index, 2);
}

// ============================================================================
// 5. W3C Traceparent Generation & Preservation
// ============================================================================
#[test]
fn traceparent_preserves_valid_and_regenerates_invalid() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert_eq!(ensure_traceparent(Some(valid)), valid);

    let generated = ensure_traceparent(None);
    assert_eq!(generated.len(), 55);
    assert!(generated.starts_with("00-"));
    assert!(generated.ends_with("-01"));

    let regenerated = ensure_traceparent(Some("garbage"));
    assert_eq!(regenerated.len(), 55);
    assert!(regenerated.starts_with("00-"));
}

// ============================================================================
// 6. Admin Server (/healthz, /readyz, /metrics, 404)
// ============================================================================
#[tokio::test]
async fn admin_server_serves_health_ready_metrics_and_404() {
    let metrics = Arc::new(ProxyMetrics::default());
    metrics.inc_total();
    metrics.inc_allowed();
    metrics.inc_reload_ok();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let m_clone = metrics.clone();
    tokio::spawn(async move {
        let _ = run_admin_server(m_clone, true, listener).await;
    });

    let client = reqwest::Client::new();
    let hz = client.get(format!("http://{addr}/healthz")).send().await.unwrap();
    assert_eq!(hz.status(), 200);

    let rz = client.get(format!("http://{addr}/readyz")).send().await.unwrap();
    assert_eq!(rz.status(), 200);

    let mt = client.get(format!("http://{addr}/metrics")).send().await.unwrap();
    assert_eq!(mt.status(), 200);
    let body = mt.text().await.unwrap();
    assert!(body.contains("sentinel_proxy_requests_total 1"));
    assert!(body.contains("sentinel_proxy_decisions_total{decision=\"allow\"} 1"));
    assert!(body.contains("sentinel_proxy_config_reloads_total{result=\"ok\"} 1"));

    let nf = client.get(format!("http://{addr}/does-not-exist")).send().await.unwrap();
    assert_eq!(nf.status(), 404);
}
