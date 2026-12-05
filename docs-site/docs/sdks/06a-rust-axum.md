---
id: rust-axum
title: "Axum Microservice Integration (Line-by-Line Guide)"
sidebar_label: "Axum Deep Dive"
slug: /sdks/rust/axum
---

# Integrating Sentinel SDK with Axum (Rust)

**Axum** (built on Tokio + Tower + Hyper) is the modern idiomatic Rust REST microservice framework. This guide explains **every line** of integrating `sentinel-authz-sdk` into an Axum service with shared `AppState`, ergonomic error conversion (`IntoResponse`), route-level authorization, `can_batch` filtering, and gRPC (`tonic`) multiplexing.

## 1. Dependencies (`Cargo.toml`)

```toml
[dependencies]
axum = "0.7"
sentinel-authz-sdk = { path = "../../sdks/rust" }
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
tokio = { version = "1.42", features = ["rt-multi-thread", "macros"] }
```

---

## 2. Shared State & Typed Error Mapping (`src/main.rs`)

```rust
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
    Json, Router,
};
use sentinel_authz_sdk::{
    CanRequest, PrincipalInput, ResourceInput, SentinelClient, SentinelClientOptions,
    SentinelError, Transport,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

#[derive(Clone)]
struct AppState {
    sentinel: Arc<SentinelClient>,
}

/// Maps both end-user RBAC denials and Sentinel SDK errors to clean HTTP responses.
enum ApiError {
    Unauthenticated,
    Forbidden(String),
    Sentinel(SentinelError),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Unauthenticated => {
                (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Authentication required" }))).into_response()
            }
            ApiError::Forbidden(detail) => {
                (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden", "detail": detail }))).into_response()
            }
            ApiError::Sentinel(SentinelError::Forbidden(msg)) => {
                // Service's own App API Key policy denied this Sentinel call
                (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Service API key policy denied", "detail": msg }))).into_response()
            }
            ApiError::Sentinel(SentinelError::Unauthorized(msg)) => {
                // Service's own App API Key expired or was revoked
                (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "Service API key expired", "detail": msg }))).into_response()
            }
            ApiError::Sentinel(err) => {
                (StatusCode::BAD_GATEWAY, Json(json!({ "error": err.to_string() }))).into_response()
            }
        }
    }
}

impl From<SentinelError> for ApiError {
    fn from(err: SentinelError) -> Self {
        ApiError::Sentinel(err)
    }
}
```

### Line-by-Line Explanation
- **`#[derive(Clone)] struct AppState { sentinel: Arc<SentinelClient> }`**: Axum clones `AppState` on every incoming request. Wrapping `SentinelClient` in `Arc<...>` makes cloning an O(1) atomic pointer increment while sharing the underlying `reqwest::Client` connection pool / `tonic` HTTP/2 channel across all Tokio worker tasks.
- **`enum ApiError` + `impl IntoResponse`**: Lets every Axum handler use the `?` operator (`sentinel.authz().can(...).await?`) while cleanly separating **user RBAC `403`** (`ApiError::Forbidden`) from **service API key `500`/`503`** (`ApiError::Sentinel(...)`).

---

## 3. Reusable Guard Helper & Axum Route Handlers

```rust
async fn enforce(
    sentinel: &SentinelClient,
    headers: &HeaderMap,
    action: &str,
    resource_type: &str,
    resource_id: &str,
) -> Result<i64, ApiError> {
    let user_id = headers
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthenticated)?;

    let tenant_id = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let decision = sentinel
        .authz()
        .can(
            &CanRequest {
                principal: PrincipalInput {
                    entity_type: "User".into(),
                    id: user_id.into(),
                    roles: None,
                    attributes: None,
                },
                action: action.into(),
                resource: ResourceInput {
                    entity_type: resource_type.into(),
                    id: resource_id.into(),
                    parents: None,
                    attributes: None,
                },
                context: None,
                tenant_id,
            },
            None,
        )
        .await?;

    if !decision.allowed {
        return Err(ApiError::Forbidden(format!(
            "Principal '{user_id}' cannot '{action}' {resource_type} '{resource_id}'"
        )));
    }
    Ok(decision.policy_version)
}

async fn get_document(
    State(state): State<AppState>,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let version = enforce(&state.sentinel, &headers, "View", "Document", &doc_id).await?;
    Ok(Json(json!({ "docId": doc_id, "policyVersion": version })))
}

async fn edit_document(
    State(state): State<AppState>,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let version = enforce(&state.sentinel, &headers, "Edit", "Document", &doc_id).await?;
    Ok(Json(json!({ "docId": doc_id, "updated": true, "policyVersion": version })))
}

async fn get_ui_permissions(
    State(state): State<AppState>,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user_id = headers
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthenticated)?;

    let perms = state
        .sentinel
        .authz()
        .permissions(
            &json!({
                "principal": { "type": "User", "id": user_id },
                "resource": { "type": "Document", "id": doc_id }
            }),
            None,
        )
        .await?;

    Ok(Json(perms))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let transport = match std::env::var("SENTINEL_TRANSPORT").as_deref() {
        Ok("grpc") | Ok("GRPC") => Transport::Grpc,
        _ => Transport::Http,
    };

    let client = SentinelClient::new(SentinelClientOptions {
        endpoint: std::env::var("SENTINEL_ENDPOINT").unwrap_or_else(|_| "http://sentinel-pdp:8080".into()),
        grpc_endpoint: std::env::var("SENTINEL_GRPC_ENDPOINT").ok(),
        transport,
        default_app_id: Some(std::env::var("SENTINEL_APP_ID").unwrap_or_else(|_| "app_global_corp_hierarchy".into())),
        api_key: Some(std::env::var("SENTINEL_API_KEY").expect("SENTINEL_API_KEY is required")),
        timeout: Duration::from_secs(5),
        ..Default::default()
    })?;

    let app = Router::new()
        .route("/api/documents/:doc_id", get(get_document).put(edit_document))
        .route("/api/documents/:doc_id/permissions", get(get_ui_permissions))
        .with_state(AppState { sentinel: Arc::new(client) });

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

### Line-by-Line Explanation
- **`enforce(&state.sentinel, &headers, "View", "Document", &doc_id).await?`**: Single async guard helper usable in any Axum handler; `?` short-circuits immediately with `401`, `403`, `500`, or `503` via `ApiError::into_response`.
- **`Transport::Grpc` vs `Transport::Http`**: Controlled purely by `SENTINEL_TRANSPORT=grpc` at deploy time — under gRPC, `sentinel-authz-sdk` uses `tonic` HTTP/2 with `x-api-key` metadata; under HTTP, it uses `reqwest` with `rustls-tls` and `X-Api-Key`.
- **`axum::serve(listener, app).await?`**: Runs non-blocking on Tokio's multi-threaded work-stealing runtime with zero mutex contention on the authorization hot path.
