use sentinel_authz_sdk::{
    CanRequest, PrincipalInput, ResourceInput, SentinelClient, SentinelClientOptions,
    SentinelError, Transport,
};
use std::time::Duration;

// Run:
//   export SENTINEL_ENDPOINT=http://localhost:8080
//   export SENTINEL_APP_ID=app_global_corp_hierarchy
//   export SENTINEL_API_KEY=snt_live_...
//   export SENTINEL_TRANSPORT=http   # or grpc
//   cd sdks/rust/sample && cargo run

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = std::env::var("SENTINEL_API_KEY")
        .expect("Set SENTINEL_API_KEY to a scoped App API Key (snt_live_...)");

    let transport = match std::env::var("SENTINEL_TRANSPORT").as_deref() {
        Ok("grpc") | Ok("GRPC") => Transport::Grpc,
        _ => Transport::Http,
    };

    let sentinel = SentinelClient::new(SentinelClientOptions {
        endpoint: std::env::var("SENTINEL_ENDPOINT")
            .unwrap_or_else(|_| "http://localhost:8080".into()),
        grpc_endpoint: std::env::var("SENTINEL_GRPC_ENDPOINT").ok(),
        transport,
        default_app_id: Some(
            std::env::var("SENTINEL_APP_ID")
                .unwrap_or_else(|_| "app_global_corp_hierarchy".into()),
        ),
        api_key: Some(api_key),
        timeout: Duration::from_secs(5),
        ..Default::default()
    })?;

    match sentinel
        .authz()
        .can(
            &CanRequest {
                principal: PrincipalInput {
                    entity_type: "User".into(),
                    id: "vp_marcus".into(),
                    roles: None,
                    attributes: None,
                },
                action: "View".into(),
                resource: ResourceInput {
                    entity_type: "Document".into(),
                    id: "doc_emea_q4_plan".into(),
                    parents: None,
                    attributes: None,
                },
                context: None,
                tenant_id: None,
            },
            None,
        )
        .await
    {
        Ok(res) => println!(
            "[Can] allowed={} decision={} v{}",
            res.allowed, res.decision, res.policy_version
        ),
        Err(SentinelError::Forbidden(msg)) => eprintln!("Denied by App API Key policy: {msg}"),
        Err(SentinelError::Unauthorized(msg)) => eprintln!("Invalid or revoked API key: {msg}"),
        Err(e) => return Err(e.into()),
    }

    let perms = sentinel
        .authz()
        .permissions(
            &serde_json::json!({
                "principal": { "type": "User", "id": "dir_priya" },
                "resource": { "type": "Document", "id": "doc_emea_eng_arch" }
            }),
            None,
        )
        .await?;
    println!("[Permissions] {perms}");

    Ok(())
}
