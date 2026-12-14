---
id: rust
title: Rust SDK — Agent Mesh Integration
sidebar_label: Rust (Axum / Reqwest)
---

# Rust SDK: Sentinel Agent Mesh Integration

`sentinel-authz-sdk` ships with a **zero-extra-dependency** `delegation` module (pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and RFC 4648 `base64url`). This page documents every struct, enum variant, constant, and method, followed by complete **Reqwest Orchestrator** and **Axum Specialist** examples with line-by-line explanations.

---

## 1. Cargo Dependency

```toml
[dependencies]
sentinel-authz-sdk = "2.0.0"
axum = "0.7"
reqwest = { version = "0.12", features = ["json"] }
serde_json = "1"
tokio = { version = "1", features = ["full"] }
```

---

## 2. API Reference (`sentinel_authz_sdk`)

### Constants & Error Enum
- **`pub const DELEGATION_HEADER: &str = "X-Sentinel-Delegation"`**: Canonical HTTP header name.
- **`pub enum DelegationError`** (derives `Debug, thiserror::Error, PartialEq, Eq`):
  - `InvalidInput(String)` — Empty `root_principal`, empty `calling_agent_id`, or `max_depth < 1`.
  - `MalformedToken` — Token does not have `<payload>.<sig>` structure or invalid base64url/JSON.
  - `InvalidSignature` — Constant-time HMAC-SHA256 comparison failed.
  - `Expired` — Current Unix timestamp exceeds `expires_at_unix`.
  - `DepthExceeded { depth: u32, max_depth: u32 }` — Hop count exceeds `max_depth`.
  - `CycleDetected(String)` — `calling_agent_id` already exists in `agent_chain`.
  - `MissingHeader` — `X-Sentinel-Delegation` not found in headers.

### `pub struct DelegationChain`
Derives `Debug, Clone, Serialize, Deserialize, PartialEq, Eq`.

#### Fields
| Field | Type | Description |
| :--- | :--- | :--- |
| `root_principal` | `String` | Originating human or system principal |
| `origin_role` | `String` | Originating caller role |
| `tenant_id` | `String` | Tenant isolation boundary |
| `workflow_id` | `String` | Active workflow/session ID |
| `delegation_depth` | `u32` | Hop count (`0` at root) |
| `max_depth` | `u32` | Maximum allowed hops |
| `agent_chain` | `Vec<String>` | Ordered list of traversed agent IDs |
| `allowed_scopes` | `Vec<String>` | Permitted actions after strict attenuation |
| `hitl_approved` | `bool` | Whether human-in-the-loop approval is active |
| `expires_at_unix` | `i64` | Unix epoch seconds expiration |

#### Methods
| Method | Signature | Description |
| :--- | :--- | :--- |
| **`DelegationChain::start(...)`** | `(root_principal, origin_role, tenant_id, workflow_id, allowed_scopes: Vec<String>, max_depth: u32, ttl_seconds: i64, hitl_approved: bool) -> Result<Self, DelegationError>` | Creates a Hop-0 root chain; defaults `allowed_scopes` when empty and clamps `ttl_seconds >= 30`. |
| **`.next_hop(...)`** | `(&self, calling_agent_id: &str, attenuate_scopes: Option<&[String]>, hitl_approved: Option<bool>) -> Result<Self, DelegationError>` | Increments `delegation_depth`, checks for cycles and depth overflow, and strictly intersects `allowed_scopes`. |
| **`.sign(secret)`** | `(&self, secret: &[u8]) -> Result<String, DelegationError>` | Serializes to JSON + `base64url` and appends `.` + `base64url(HMAC-SHA256)`. |
| **`.to_headers(secret)`** | `(&self, secret: &[u8]) -> Result<HashMap<String, String>, DelegationError>` | Returns a `HashMap` containing `("X-Sentinel-Delegation", token)`. |
| **`DelegationChain::verify(...)`** | `(token: &str, secret: &[u8]) -> Result<Self, DelegationError>` | Verifies HMAC-SHA256 in constant time, checks expiry (`verify_at` also available for deterministic testing), and checks `delegation_depth <= max_depth`. |
| **`DelegationChain::from_headers(...)`** | `(headers: &HashMap<String, String>, secret: &[u8]) -> Result<Self, DelegationError>` | Case-insensitively extracts `X-Sentinel-Delegation` and calls `verify(...)`. |
| **`.to_sentinel_context(...)`** | `(&self, delegation_signed: bool) -> serde_json::Value` | Emits the exact Cedar `context` JSON object expected by `SentinelClient::can(...)`. |

---

## 3. Orchestrator Agent Example (Outbound `reqwest`)

```rust
use sentinel_authz_sdk::DelegationChain;                             // Line 1
use serde_json::json;                                                // Line 2

pub async fn dispatch_to_billing_agent(                              // Line 4
    delegation_secret: &[u8], agent_key: &str,                       // Line 5
    user_id: &str, origin_role: &str,                                // Line 6
    tenant_id: &str, workflow_id: &str,                              // Line 7
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {         // Line 8
    let root = DelegationChain::start(                               // Line 9
        format!("User::{user_id}"),                                  // Line 10
        origin_role,                                                 // Line 11
        tenant_id,                                                   // Line 12
        workflow_id,                                                 // Line 13
        vec!["order_work".into(), "get_update".into(), "invoke_tool".into()], // Line 14
        3, 600, true,                                                // Line 15
    )?;

    let hop1 = root.next_hop(                                        // Line 18
        "support-orchestrator",                                      // Line 19
        Some(&["invoke_tool".into()]),                               // Line 20
        None,                                                        // Line 21
    )?;
    let delegation_headers = hop1.to_headers(delegation_secret)?;    // Line 23

    let client = reqwest::Client::new();                             // Line 25
    let mut req = client                                             // Line 26
        .post("https://billing-agent.internal/mcp")                  // Line 27
        .header("X-Sentinel-Agent-Key", agent_key)                   // Line 28
        .header("X-Sentinel-Agent-Id", "support-orchestrator")       // Line 29
        .json(&json!({                                               // Line 30
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",       // Line 31
            "params": { "name": "issue_refund", "arguments": { "invoice_id": "inv_99" } } // Line 32
        }));

    for (k, v) in delegation_headers {                               // Line 35
        req = req.header(k, v);                                      // Line 36
    }

    Ok(req.send().await?.json::<serde_json::Value>().await?)         // Line 39
}
```

### Line-by-Line Explanation (Orchestrator)
- **Lines 9–16 (`DelegationChain::start`)**: Creates the Hop-0 root chain with `max_depth = 3`, `ttl_seconds = 600`, and `hitl_approved = true`.
- **Lines 18–22 (`root.next_hop`)**: Increments `delegation_depth` to `1`, records `"support-orchestrator"`, and strictly narrows `allowed_scopes` to `["invoke_tool"]`. Returns `Err(DelegationError::CycleDetected | DepthExceeded)` if violated.
- **Lines 23 & 35–37**: Signs the token with `delegation_secret` and attaches `X-Sentinel-Delegation` onto the outbound `reqwest::RequestBuilder`.

---

## 4. Specialist Agent Example (Axum MCP Handler)

```rust
use axum::{http::{HeaderMap, StatusCode}, Json};                     // Line 1
use sentinel_authz_sdk::{DelegationChain, SentinelClient};           // Line 2
use serde_json::{json, Value};                                       // Line 3
use std::collections::HashMap;                                       // Line 4

pub async fn handle_mcp_call(                                        // Line 6
    headers: HeaderMap,                                              // Line 7
    Json(body): Json<Value>,                                         // Line 8
    sentinel: &SentinelClient,                                       // Line 9
    delegation_secret: &[u8],                                        // Line 10
) -> (StatusCode, Json<Value>) {                                     // Line 11
    let rpc_id = body.get("id").cloned().unwrap_or(Value::Null);     // Line 12
    let tool_name = body["params"]["name"].as_str().unwrap_or("");   // Line 13
    let caller_agent = headers                                       // Line 14
        .get("x-sentinel-agent-id")                                  // Line 15
        .and_then(|v| v.to_str().ok())                               // Line 16
        .unwrap_or("");                                              // Line 17

    let hdr_map: HashMap<String, String> = headers                   // Line 19
        .iter()                                                      // Line 20
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_string(), s.to_string()))) // Line 21
        .collect();                                                  // Line 22

    let chain = match DelegationChain::from_headers(&hdr_map, delegation_secret) { // Line 24
        Ok(c) => c,                                                  // Line 25
        Err(err) => {                                                // Line 26
            return (                                                 // Line 27
                StatusCode::FORBIDDEN,                               // Line 28
                Json(json!({                                         // Line 29
                    "jsonrpc": "2.0", "id": rpc_id,                  // Line 30
                    "error": { "code": -32003, "message": format!("Delegation invalid: {err}") } // Line 31
                })),
            );
        }
    };

    let ctx = chain.to_sentinel_context(true);                       // Line 37
    let allowed = sentinel                                           // Line 38
        .can(                                                        // Line 39
            "Agent", caller_agent,                                   // Line 40
            "invoke_tool",                                           // Line 41
            "AgentInterface", &format!("billing-agent/{tool_name}"), // Line 42
            Some(ctx),                                               // Line 43
        )
        .await                                                       // Line 45
        .unwrap_or(false);                                           // Line 46

    if !allowed {                                                    // Line 48
        return (                                                     // Line 49
            StatusCode::FORBIDDEN,                                   // Line 50
            Json(json!({                                             // Line 51
                "jsonrpc": "2.0", "id": rpc_id,                      // Line 52
                "error": { "code": -32003, "message": format!("Denied: {caller_agent}") } // Line 53
            })),
        );
    }

    (StatusCode::OK, Json(json!({ "jsonrpc": "2.0", "id": rpc_id, "result": { "workflow_id": chain.workflow_id } }))) // Line 58
}
```

### Line-by-Line Explanation (Specialist)
- **Lines 12–17**: Extracts JSON-RPC `id`, target MCP tool name (`params.name`), and caller agent ID.
- **Lines 19–22**: Converts Axum's `HeaderMap` into a `HashMap<String, String>` for `DelegationChain::from_headers`.
- **Lines 24–35 (`DelegationChain::from_headers`)**: Verifies the HMAC-SHA256 signature in constant time, checks expiry, and checks depth limits. Any `Err(DelegationError)` short-circuits fail-closed with HTTP `403` + JSON-RPC `-32003`.
- **Lines 37–46 (`sentinel.can`)**: Builds the Cedar context JSON via `chain.to_sentinel_context(true)` and queries Sentinel PDP. Notice `.unwrap_or(false)` on Line 46 — guaranteeing fail-closed denial if the PDP is unreachable.
- **Lines 48–58**: Rejects denied requests before executing tool logic; returns `200 OK` only when both delegation verification and Cedar evaluation succeed.
