use sentinel_proxy::config::is_valid_app_id;
use sentinel_proxy::config::parse_config_str;
use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
use sentinel_proxy::extractor::{AuthzPlan, ExtractionEngine, IncomingRequestContext};
use sentinel_proxy::pdp::build_pdp_client;
use sentinel_proxy::proxy::{is_safe_request_path, run_proxy_server, ProxyState};
use sentinel_proxy::telemetry::ProxyMetrics;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;

#[test]
fn path_safety_matrix_blocks_all_traversal_and_encoding_variants() {
    let safe_paths = [
        "/",
        "/healthz",
        "/api/v1/assets/hero-banner-q4",
        "/api/v1/users/alice.smith@example.com/profile",
        "/api/v1/items/a_b-c.1",
    ];
    for p in safe_paths {
        assert!(is_safe_request_path(p), "expected safe path: {p}");
    }

    let unsafe_paths = [
        "api/v1/no-leading-slash",
        "//api/v1/double-slash",
        "/api//v1/inner-double",
        "/public/../api/secret",
        "/api/v1/./secret",
        "/api/v1/..",
        "/api/v1/.",
        "/public/%2e%2e/api/secret",
        "/public/%2E%2E/api/secret",
        "/api/v1/assets%2fsecret",
        "/api/v1/assets%2Fsecret",
        "/api/v1/assets%5csecret",
        "/api/v1/assets\\secret",
        "/api/v1/assets/%00",
    ];
    for p in unsafe_paths {
        assert!(!is_safe_request_path(p), "expected unsafe path to be rejected: {p}");
    }
}

#[test]
fn app_id_validation_blocks_path_injection() {
    assert!(is_valid_app_id("app_brand_dam"));
    assert!(is_valid_app_id("app.v2-prod_01"));
    assert!(!is_valid_app_id(""));
    assert!(!is_valid_app_id("."));
    assert!(!is_valid_app_id(".."));
    assert!(!is_valid_app_id("../admin"));
    assert!(!is_valid_app_id("app/other"));
    assert!(!is_valid_app_id("app?foo=bar"));
    assert!(!is_valid_app_id("app#frag"));
}

#[tokio::test]
async fn all_transforms_and_json_pointer_work_deterministically() {
    let yaml = r#"
version: "1"
sentinel:
  endpoint: "http://127.0.0.1:8081"
  app_id: "app_transforms"
defaults:
  principal:
    type: { literal: "User" }
    id:
      sources:
        - header: X-Raw-User
      transforms:
        - trim
        - strip_prefix: "USR:"
        - strip_suffix: "@CORP.LOCAL"
        - lowercase
    roles:
      sources:
        - header: X-Roles
      transforms:
        - split: "|"
        - trim
        - uppercase
      required: false
routes:
  - name: pointer_route
    methods: [POST]
    path: "/items"
    action:
      sources:
        - header: X-Action
      transforms:
        - default: "View"
    resource:
      type: { literal: "Item" }
      id: { body_json: "/nested/items/0/id" }
"#;
    let cfg = parse_config_str(yaml).unwrap();
    let reg = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers).unwrap());
    let engine = ExtractionEngine::from_config(&cfg, reg);

    let mut headers = HashMap::new();
    headers.insert("x-raw-user".to_string(), "  USR:Alice.Smith@CORP.LOCAL  ".to_string());
    headers.insert("x-roles".to_string(), " viewer | editor ".to_string());

    let body = br#"{"nested":{"items":[{"id":"ptr-item-99"}]}}"#.to_vec();
    let mut ctx = IncomingRequestContext::new(
        "POST".to_string(),
        "/items".to_string(),
        None,
        None,
        "10.0.0.5".to_string(),
        HashMap::new(),
        headers,
        Some(body),
    );

    let plan = engine.build_plan(&cfg, &cfg.routes[0], &mut ctx).await.unwrap();
    match plan {
        AuthzPlan::Single(i) => {
            assert_eq!(i.principal.id, "alice.smith");
            assert_eq!(i.principal.roles, vec!["VIEWER", "EDITOR"]);
            assert_eq!(i.action, "View");
            assert_eq!(i.resource.id, "ptr-item-99");
        }
        other => panic!("expected Single plan, got {other:?}"),
    }
}

#[tokio::test]
async fn malformed_json_body_returns_400_extraction_error() {
    let yaml = r#"
version: "1"
sentinel:
  endpoint: "http://127.0.0.1:8081"
  app_id: "app_bad_json"
defaults:
  principal:
    type: { literal: "User" }
    id: { header: X-User-Id }
routes:
  - name: create
    methods: [POST]
    path: "/items"
    action: { literal: "Create" }
    resource:
      type: { literal: "Item" }
      id: { body_json: "$.id" }
"#;
    let cfg = parse_config_str(yaml).unwrap();
    let reg = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers).unwrap());
    let engine = ExtractionEngine::from_config(&cfg, reg);

    let mut headers = HashMap::new();
    headers.insert("x-user-id".to_string(), "alice".to_string());
    let mut ctx = IncomingRequestContext::new(
        "POST".to_string(),
        "/items".to_string(),
        None,
        None,
        "127.0.0.1".to_string(),
        HashMap::new(),
        headers,
        Some(b"{not valid json".to_vec()),
    );

    let err = engine.build_plan(&cfg, &cfg.routes[0], &mut ctx).await.unwrap_err();
    assert_eq!(err.status_code(), 400);
}

#[tokio::test]
async fn chaos_pdp_outage_fail_closed_503_and_upstream_outage_502() {
    // 1. Dead PDP endpoint (port 1) + on_pdp_error: deny -> 503 Service Unavailable
    let yaml = r#"
version: "1"
upstream:
  url: "http://127.0.0.1:1"
sentinel:
  transport: http
  endpoint: "http://127.0.0.1:1"
  app_id: "app_chaos"
  timeout_ms: 200
  on_pdp_error: deny
defaults:
  principal:
    type: { literal: "User" }
    id: { header: X-User-Id }
routes:
  - name: bypass_dead_upstream
    methods: [GET]
    path: "/bypass"
    authz: bypass
  - name: protected
    methods: [GET]
    path: "/items/{id}"
    action: { literal: "View" }
    resource:
      type: { literal: "Item" }
      id: { path_param: id }
"#;
    let cfg = parse_config_str(yaml).unwrap();
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics.clone()).await.unwrap();
    let state = Arc::new(ProxyState::new(cfg, pdp, metrics.clone()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_proxy_server(state, listener).await;
    });

    let client = reqwest::Client::new();
    let r = client
        .get(format!("http://{addr}/items/42"))
        .header("X-User-Id", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(metrics.pdp_errors.load(std::sync::atomic::Ordering::Relaxed), 1);

    // 2. Dead upstream on bypass route -> 502 Bad Gateway
    let r = client.get(format!("http://{addr}/bypass")).send().await.unwrap();
    assert_eq!(r.status(), 502);
    assert_eq!(metrics.upstream_errors.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn embedded_cedar_industry_parity_fintech_sod_and_legal_ethical_wall() {
    // Verify FinTech Maker-Checker forbid-overrides-permit in Embedded Cedar Edge Mode
    let yaml = r#"
version: "1"
sentinel:
  mode: embedded
  endpoint: "http://127.0.0.1:1"
  app_id: "app_fintech"
  embedded:
    static_namespace: "Treasury"
    static_policies: |
      permit (
        principal in Treasury::Role::"Officer",
        action == Treasury::Action::"ApproveWire",
        resource is Treasury::Wire
      );
      forbid (
        principal,
        action == Treasury::Action::"ApproveWire",
        resource is Treasury::Wire
      ) when { resource.initiator == principal.id };
defaults:
  principal:
    type: { literal: "User" }
    id: { header: X-User-Id }
    roles:
      sources:
        - header: X-Roles
      transforms: [{ split: "," }, trim]
    attributes:
      id: { header: X-User-Id }
routes:
  - name: approve_wire
    methods: [POST]
    path: "/wires/{id}/approve"
    action: { literal: "ApproveWire" }
    resource:
      type: { literal: "Wire" }
      id: { path_param: id }
      attributes:
        initiator: { body_json: "$.initiator" }
"#;
    let cfg = parse_config_str(yaml).unwrap();
    let metrics = Arc::new(ProxyMetrics::default());
    let pdp = build_pdp_client(&cfg.sentinel, metrics).await.unwrap();
    let reg = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers).unwrap());
    let engine = ExtractionEngine::from_config(&cfg, reg);

    // Self-approval by Officer alice -> MUST be DENIED by forbid
    let mut h1 = HashMap::new();
    h1.insert("x-user-id".to_string(), "alice".to_string());
    h1.insert("x-roles".to_string(), "Officer".to_string());
    let mut pp = HashMap::new();
    pp.insert("id".to_string(), "w-1".to_string());
    let mut ctx1 = IncomingRequestContext::new(
        "POST".into(),
        "/wires/w-1/approve".into(),
        None,
        None,
        "127.0.0.1".into(),
        pp.clone(),
        h1,
        Some(br#"{"initiator":"alice"}"#.to_vec()),
    );
    let AuthzPlan::Single(in1) = engine.build_plan(&cfg, &cfg.routes[0], &mut ctx1).await.unwrap() else {
        panic!("expected single");
    };
    assert!(!pdp.check_can(&in1, None).await.unwrap().allowed);

    // Second Officer bob approves alice's wire -> ALLOWED!
    let mut h2 = HashMap::new();
    h2.insert("x-user-id".to_string(), "bob".to_string());
    h2.insert("x-roles".to_string(), "Officer".to_string());
    let mut ctx2 = IncomingRequestContext::new(
        "POST".into(),
        "/wires/w-1/approve".into(),
        None,
        None,
        "127.0.0.1".into(),
        pp,
        h2,
        Some(br#"{"initiator":"alice"}"#.to_vec()),
    );
    let AuthzPlan::Single(in2) = engine.build_plan(&cfg, &cfg.routes[0], &mut ctx2).await.unwrap() else {
        panic!("expected single");
    };
    assert!(pdp.check_can(&in2, None).await.unwrap().allowed);
}
