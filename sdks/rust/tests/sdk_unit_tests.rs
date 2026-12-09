use sentinel_authz_sdk::{
    CanRequest, EntityRef, PrincipalInput, ResourceInput, SentinelClient, SentinelClientOptions,
    SentinelError, Transport,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_http_server(
    status: u16,
    body: &'static str,
    delay: Duration,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_clone = captured.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let cap = cap_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
                cap.lock().unwrap().push(raw_req);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), captured)
}

#[tokio::test]
async fn http_can_sends_all_auth_headers_and_parses_response() {
    let (endpoint, captured) = spawn_mock_http_server(
        200,
        r#"{"allowed":true,"decision":"Allow","policyVersion":4,"determiningPolicies":["p1"],"errors":[],"evaluationDurationMs":0.2}"#,
        Duration::ZERO,
    )
    .await;

    let opts = SentinelClientOptions {
        endpoint,
        transport: Transport::Http,
        default_app_id: Some("app_rust".into()),
        api_key: Some("snt_live_rust_key".into()),
        bearer_token: Some("jwt_rust".into()),
        platform_admin_key: Some("adm_rust".into()),
        oauth_client_id: Some("m2m_rust".into()),
        auth_headers_provider: Some(Arc::new(|_ctx| {
            let mut m = HashMap::new();
            m.insert("X-Custom-Hmac".to_string(), "sig-rust".to_string());
            m
        })),
        enable_opentelemetry: true,
        slow_request_threshold: Duration::from_millis(250),
        ..Default::default()
    };

    let client = SentinelClient::new(opts).unwrap();
    let resp = client
        .authz()
        .can(
            &CanRequest {
                principal: PrincipalInput {
                    entity_type: "User".into(),
                    id: "alice".into(),
                    roles: Some(vec!["Viewer".into()]),
                    attributes: None,
                },
                action: "View".into(),
                resource: ResourceInput {
                    entity_type: "Doc".into(),
                    id: "d1".into(),
                    parents: Some(vec![EntityRef {
                        entity_type: "Folder".into(),
                        id: "f1".into(),
                    }]),
                    attributes: None,
                },
                context: Some(json!({"ip": "10.0.0.1"})),
                tenant_id: Some("t1".into()),
            },
            None,
        )
        .await
        .unwrap();

    assert!(resp.allowed);
    assert_eq!(resp.policy_version, 4);

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let raw = reqs[0].to_ascii_lowercase();
    assert!(raw.contains("post /api/v1/apps/app_rust/authorize/can"));
    assert!(raw.contains("x-api-key: snt_live_rust_key"));
    assert!(raw.contains("authorization: bearer jwt_rust"));
    assert!(raw.contains("x-platform-admin-key: adm_rust"));
    assert!(raw.contains("x-oauth-client-id: m2m_rust"));
    assert!(raw.contains("x-custom-hmac: sig-rust"));
}

#[tokio::test]
async fn http_data_plane_can_batch_permissions_and_explain_work() {
    let (ep_batch, _) = spawn_mock_http_server(
        200,
        r#"{"policyVersion":2,"results":[{"correlationId":"c1","allowed":true}]}"#,
        Duration::ZERO,
    )
    .await;
    let c1 = SentinelClient::new(SentinelClientOptions {
        endpoint: ep_batch,
        default_app_id: Some("app_rust".into()),
        ..Default::default()
    })
    .unwrap();
    let b = c1.authz().can_batch(&json!({"items": []}), None).await.unwrap();
    assert_eq!(b["results"][0]["allowed"], true);

    let (ep_perms, _) = spawn_mock_http_server(
        200,
        r#"{"policyVersion":2,"permissions":["View","Edit"]}"#,
        Duration::ZERO,
    )
    .await;
    let c2 = SentinelClient::new(SentinelClientOptions {
        endpoint: ep_perms,
        default_app_id: Some("app_rust".into()),
        ..Default::default()
    })
    .unwrap();
    let p = c2.authz().permissions(&json!({}), None).await.unwrap();
    assert_eq!(p["permissions"][1], "Edit");

    let (ep_explain, _) = spawn_mock_http_server(
        200,
        r#"{"allowed":true,"determiningPolicies":["p1"]}"#,
        Duration::from_millis(15),
    )
    .await;
    let c3 = SentinelClient::new(SentinelClientOptions {
        endpoint: ep_explain,
        default_app_id: Some("app_rust".into()),
        slow_request_threshold: Duration::from_millis(5),
        ..Default::default()
    })
    .unwrap();
    let ex = c3.authz().explain(&json!({}), None).await.unwrap();
    assert_eq!(ex["allowed"], true);
}

#[tokio::test]
async fn http_maps_all_error_status_codes_and_validates_missing_app_id() {
    let no_app = SentinelClient::new(SentinelClientOptions::default()).unwrap();
    let missing_err = no_app.policies().list(None).await.unwrap_err();
    assert!(matches!(missing_err, SentinelError::Validation(_)));

    for (code, check) in [
        (400u16, "validation"),
        (422u16, "validation"),
        (401u16, "unauthorized"),
        (403u16, "forbidden"),
        (404u16, "not_found"),
        (500u16, "transport"),
    ] {
        let (ep, _) = spawn_mock_http_server(code, r#"{"title":"err"}"#, Duration::ZERO).await;
        let client = SentinelClient::new(SentinelClientOptions {
            endpoint: ep,
            default_app_id: Some("app_rust".into()),
            ..Default::default()
        })
        .unwrap();
        let err = client.policies().list(None).await.unwrap_err();
        match (check, err) {
            ("validation", SentinelError::Validation(_)) => {}
            ("unauthorized", SentinelError::Unauthorized(_)) => {}
            ("forbidden", SentinelError::Forbidden(_)) => {}
            ("not_found", SentinelError::NotFound(_)) => {}
            ("transport", SentinelError::Transport(_)) => {}
            (expected, actual) => panic!("HTTP {code}: expected {expected}, got {actual:?}"),
        }
    }
}
