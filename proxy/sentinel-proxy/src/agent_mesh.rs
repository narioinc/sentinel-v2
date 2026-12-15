use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info_span, warn};

/// Standard HTTP header carrying the signed Sentinel Agent Mesh delegation chain.
pub const DELEGATION_HEADER: &str = "X-Sentinel-Delegation";

/// JSON-RPC 2.0 error code returned fail-closed when Sentinel PDP denies an MCP or A2A call.
pub const JSONRPC_FORBIDDEN_CODE: i64 = -32003;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAgentMeshCall {
    pub protocol: String,
    pub rpc_id: Option<Value>,
    pub method: String,
    pub action: String,
    pub target_agent_id: String,
    pub interface_name: String,
    pub resource_id: String,
    pub task_id: Option<String>,
    pub workflow_id: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AgentMeshError {
    #[error("Request body must be a valid JSON-RPC 2.0 object")]
    InvalidJsonRpcObject,
    #[error("Missing or empty JSON-RPC 'method' field")]
    MissingMethod,
    #[error("Unsupported MCP method '{0}'")]
    UnsupportedMcpMethod(String),
    #[error("Unsupported A2A method '{0}'")]
    UnsupportedA2aMethod(String),
    #[error("Missing required parameter '{0}' for method '{1}'")]
    MissingParam(String, String),
    #[error("Malformed X-Sentinel-Delegation header format")]
    MalformedDelegationHeader,
    #[error("Invalid X-Sentinel-Delegation HMAC-SHA256 signature")]
    InvalidDelegationSignature,
    #[error("X-Sentinel-Delegation token has expired")]
    DelegationExpired,
    #[error("Delegation depth {depth} exceeds maximum allowed depth {max_depth}")]
    DelegationDepthExceeded { depth: u32, max_depth: u32 },
    #[error("Agent invocation loop detected: '{0}' already exists in agent_chain")]
    DelegationCycleDetected(String),
}

/// Cross-language signed delegation payload propagated across agent hops via `X-Sentinel-Delegation`.
/// Identical JSON schema across Python, Node.js, .NET, Java, Rust SDKs, and sentinel-proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationChainPayload {
    pub root_principal: String,
    pub origin_role: String,
    pub tenant_id: String,
    pub workflow_id: String,
    pub delegation_depth: u32,
    pub max_depth: u32,
    pub agent_chain: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub hitl_approved: bool,
    pub expires_at_unix: i64,
}

/// Parses an MCP (Model Context Protocol) JSON-RPC 2.0 request into a Sentinel Agent Mesh
/// authorization tuple `(Action, AgentInterface Resource)`.
pub fn parse_mcp_jsonrpc(
    body: &Value,
    target_agent_id: &str,
) -> Result<ParsedAgentMeshCall, AgentMeshError> {
    let obj = body
        .as_object()
        .ok_or(AgentMeshError::InvalidJsonRpcObject)?;
    let rpc_id = obj.get("id").cloned();
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(AgentMeshError::MissingMethod)?;
    let params = obj.get("params").and_then(Value::as_object);

    let (action, interface_name) = match method {
        "tools/call" => {
            let tool = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AgentMeshError::MissingParam("params.name".into(), method.into())
                })?;
            ("invoke_tool".to_string(), tool.to_string())
        }
        "resources/read" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AgentMeshError::MissingParam("params.uri".into(), method.into())
                })?;
            ("read_resource".to_string(), uri.to_string())
        }
        "prompts/get" => {
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AgentMeshError::MissingParam("params.name".into(), method.into())
                })?;
            ("get_prompt".to_string(), name.to_string())
        }
        "tools/list" | "resources/list" | "prompts/list" | "initialize" => {
            ("list_capabilities".to_string(), method.to_string())
        }
        m if m.starts_with("notifications/") => {
            ("list_capabilities".to_string(), method.to_string())
        }
        other => return Err(AgentMeshError::UnsupportedMcpMethod(other.to_string())),
    };

    let workflow_id = params
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
        .and_then(|m| m.get("workflow_id"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let resource_id = format!("{target_agent_id}/{interface_name}");
    let _span = info_span!(
        "sentinel.proxy.agent_mesh.parse_mcp",
        agent_mesh.protocol = "mcp",
        mcp.method = method,
        mcp.tool_name = %interface_name,
        sentinel.action = %action,
        sentinel.resource_id = %resource_id
    )
    .entered();
    debug!(target_agent_id, method, action = %action, resource_id = %resource_id, "Parsed MCP JSON-RPC call");

    Ok(ParsedAgentMeshCall {
        protocol: "mcp".to_string(),
        rpc_id,
        method: method.to_string(),
        action,
        target_agent_id: target_agent_id.to_string(),
        interface_name,
        resource_id,
        task_id: None,
        workflow_id,
    })
}

/// Parses a Google A2A (Agent-to-Agent Protocol) JSON-RPC 2.0 request into a Sentinel Agent Mesh
/// authorization tuple `(Action, AgentInterface Resource)`.
pub fn parse_a2a_jsonrpc(
    body: &Value,
    target_agent_id: &str,
) -> Result<ParsedAgentMeshCall, AgentMeshError> {
    let obj = body
        .as_object()
        .ok_or(AgentMeshError::InvalidJsonRpcObject)?;
    let rpc_id = obj.get("id").cloned();
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(AgentMeshError::MissingMethod)?;
    let params = obj.get("params").and_then(Value::as_object);

    let action = match method {
        "tasks/send" | "tasks/sendSubscribe" | "message/send" | "message/stream" => "order_work",
        "tasks/get" => "get_update",
        "tasks/cancel" => "cancel_work",
        "tasks/pushNotification/set" | "tasks/pushNotification/get" => "check_completion",
        "agent/authenticatedExtendedCard" => "list_capabilities",
        other => return Err(AgentMeshError::UnsupportedA2aMethod(other.to_string())),
    };

    let task_id = params
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let workflow_id = params
        .and_then(|p| {
            p.get("sessionId")
                .and_then(Value::as_str)
                .or_else(|| {
                    p.get("metadata")
                        .and_then(Value::as_object)
                        .and_then(|m| m.get("workflow_id"))
                        .and_then(Value::as_str)
                })
        })
        .map(str::to_string);

    let skill_or_method = params
        .and_then(|p| p.get("metadata"))
        .and_then(Value::as_object)
        .and_then(|m| m.get("skill"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| method.replace('/', "_"));

    let resource_id = format!("{target_agent_id}/{skill_or_method}");
    let _span = info_span!(
        "sentinel.proxy.agent_mesh.parse_a2a",
        agent_mesh.protocol = "a2a",
        a2a.method = method,
        a2a.skill = %skill_or_method,
        sentinel.action = %action,
        sentinel.resource_id = %resource_id
    )
    .entered();
    debug!(target_agent_id, method, action = %action, resource_id = %resource_id, "Parsed A2A JSON-RPC call");

    Ok(ParsedAgentMeshCall {
        protocol: "a2a".to_string(),
        rpc_id,
        method: method.to_string(),
        action: action.to_string(),
        target_agent_id: target_agent_id.to_string(),
        interface_name: skill_or_method,
        resource_id,
        task_id,
        workflow_id,
    })
}

/// Builds a spec-compliant JSON-RPC 2.0 Forbidden error payload when Sentinel denies an agent call.
pub fn build_jsonrpc_forbidden_response(rpc_id: Option<Value>, reason: &str) -> Value {
    warn!(
        agent_mesh.denied_jsonrpc = true,
        jsonrpc.error_code = JSONRPC_FORBIDDEN_CODE,
        reason,
        "Sentinel Agent Mesh denied MCP/A2A JSON-RPC call"
    );
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id.unwrap_or(Value::Null),
        "error": {
            "code": JSONRPC_FORBIDDEN_CODE,
            "message": format!("Sentinel Agent Mesh denied: {reason}")
        }
    })
}

/// Pure RFC 2104 HMAC-SHA256 using `sha2::Sha256` (zero extra crate dependencies).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    let result = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Signs a `DelegationChainPayload` into `<base64url(json)>.<base64url(hmac_sha256)>`.
pub fn sign_delegation_token(
    payload: &DelegationChainPayload,
    secret: &[u8],
) -> Result<String, AgentMeshError> {
    let json_bytes =
        serde_json::to_vec(payload).map_err(|_| AgentMeshError::MalformedDelegationHeader)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json_bytes);
    let sig = hmac_sha256(secret, payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verifies signature, expiration, and depth bounds of an incoming `X-Sentinel-Delegation` token.
pub fn verify_delegation_token(
    token: &str,
    secret: &[u8],
) -> Result<DelegationChainPayload, AgentMeshError> {
    let (payload_b64, sig_b64) = token
        .trim()
        .split_once('.')
        .ok_or(AgentMeshError::MalformedDelegationHeader)?;

    let provided_sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AgentMeshError::MalformedDelegationHeader)?;
    let expected_sig = hmac_sha256(secret, payload_b64.as_bytes());

    if !constant_time_eq(&provided_sig, &expected_sig) {
        warn!(agent_mesh.delegation.error = "invalid_signature", "Delegation token HMAC signature verification failed");
        return Err(AgentMeshError::InvalidDelegationSignature);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AgentMeshError::MalformedDelegationHeader)?;
    let payload: DelegationChainPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AgentMeshError::MalformedDelegationHeader)?;

    if payload.expires_at_unix > 0 && now_unix() > payload.expires_at_unix {
        warn!(
            agent_mesh.delegation.error = "expired",
            agent_mesh.delegation.root_principal = %payload.root_principal,
            "Delegation token has expired"
        );
        return Err(AgentMeshError::DelegationExpired);
    }

    if payload.delegation_depth > payload.max_depth {
        warn!(
            agent_mesh.delegation.error = "depth_exceeded",
            agent_mesh.delegation.depth = payload.delegation_depth,
            agent_mesh.delegation.max_depth = payload.max_depth,
            "Delegation chain depth exceeds max_depth"
        );
        return Err(AgentMeshError::DelegationDepthExceeded {
            depth: payload.delegation_depth,
            max_depth: payload.max_depth,
        });
    }

    debug!(
        agent_mesh.delegation.root_principal = %payload.root_principal,
        agent_mesh.delegation.depth = payload.delegation_depth,
        agent_mesh.delegation.workflow_id = %payload.workflow_id,
        "Verified Sentinel Agent Mesh delegation token"
    );

    Ok(payload)
}

/// Advances an existing delegation chain for the next hop with strict scope attenuation
/// (downstream scopes can only be narrowed, never widened) and cycle detection.
pub fn advance_delegation_hop(
    current: &DelegationChainPayload,
    calling_agent_id: &str,
    attenuate_scopes: Option<&[String]>,
    secret: &[u8],
) -> Result<(DelegationChainPayload, String), AgentMeshError> {
    if current.agent_chain.iter().any(|a| a == calling_agent_id) {
        return Err(AgentMeshError::DelegationCycleDetected(
            calling_agent_id.to_string(),
        ));
    }

    let next_depth = current.delegation_depth.saturating_add(1);
    if next_depth > current.max_depth {
        return Err(AgentMeshError::DelegationDepthExceeded {
            depth: next_depth,
            max_depth: current.max_depth,
        });
    }

    let next_scopes = match attenuate_scopes {
        Some(requested) => current
            .allowed_scopes
            .iter()
            .filter(|s| requested.iter().any(|r| r == *s))
            .cloned()
            .collect(),
        None => current.allowed_scopes.clone(),
    };

    let mut next_chain = current.agent_chain.clone();
    next_chain.push(calling_agent_id.to_string());

    let next_payload = DelegationChainPayload {
        root_principal: current.root_principal.clone(),
        origin_role: current.origin_role.clone(),
        tenant_id: current.tenant_id.clone(),
        workflow_id: current.workflow_id.clone(),
        delegation_depth: next_depth,
        max_depth: current.max_depth,
        agent_chain: next_chain,
        allowed_scopes: next_scopes,
        hitl_approved: current.hitl_approved,
        expires_at_unix: current.expires_at_unix,
    };

    let signed = sign_delegation_token(&next_payload, secret)?;
    Ok((next_payload, signed))
}

/// Proxy-managed delegation chaining for unmodified off-the-shelf agents (Antigravity, Cline, Codex, OpenCode).
/// - If `incoming_header` is `Some`, verifies it and advances the hop for `calling_agent_id`.
/// - If `incoming_header` is `None`, mints Hop 1 on behalf of the calling agent so downstream proxies
///   receive a tamper-proof signed `X-Sentinel-Delegation` header.
#[allow(clippy::too_many_arguments)]
pub fn proxy_verify_or_mint_delegation(
    incoming_header: Option<&str>,
    calling_agent_id: &str,
    tenant_id: &str,
    origin_role: &str,
    workflow_id: &str,
    max_depth: u32,
    ttl_seconds: i64,
    secret: &[u8],
) -> Result<(DelegationChainPayload, String), AgentMeshError> {
    let _span = info_span!(
        "sentinel.proxy.agent_mesh.delegation",
        agent_mesh.caller_id = calling_agent_id,
        sentinel.tenant_id = tenant_id,
        agent_mesh.workflow_id = workflow_id,
        agent_mesh.has_incoming_chain = incoming_header.is_some_and(|s| !s.trim().is_empty())
    )
    .entered();

    if let Some(raw) = incoming_header.filter(|s| !s.trim().is_empty()) {
        let verified = verify_delegation_token(raw, secret)?;
        advance_delegation_hop(&verified, calling_agent_id, None, secret)
    } else {
        let initial = DelegationChainPayload {
            root_principal: format!("Agent::{calling_agent_id}"),
            origin_role: origin_role.to_string(),
            tenant_id: tenant_id.to_string(),
            workflow_id: workflow_id.to_string(),
            delegation_depth: 1,
            max_depth,
            agent_chain: vec![calling_agent_id.to_string()],
            allowed_scopes: vec![
                "order_work".into(),
                "get_update".into(),
                "check_completion".into(),
                "invoke_tool".into(),
                "read_resource".into(),
            ],
            hitl_approved: false,
            expires_at_unix: now_unix() + ttl_seconds.max(60),
        };
        let signed = sign_delegation_token(&initial, secret)?;
        Ok((initial, signed))
    }
}

/// Converts a verified `DelegationChainPayload` into the exact Cedar `context` JSON object
/// expected by Sentinel Agent Mesh compiled policies.
pub fn delegation_to_cedar_context(payload: &DelegationChainPayload, signed: bool) -> Value {
    json!({
        "workflow_id": payload.workflow_id,
        "delegation_depth": payload.delegation_depth,
        "origin_role": payload.origin_role,
        "hitl_approved": payload.hitl_approved,
        "delegation_signed": signed,
        "root_principal": payload.root_principal,
        "agent_chain": payload.agent_chain,
        "allowed_scopes": payload.allowed_scopes
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &[u8] = b"sentinel-agent-mesh-test-secret-32b";

    #[test]
    fn mcp_tools_call_parses_action_and_resource() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "issue_refund",
                "arguments": { "invoice_id": "inv_123" },
                "_meta": { "workflow_id": "wf_99" }
            }
        });
        let parsed = parse_mcp_jsonrpc(&body, "billing-agent").expect("valid MCP call");
        assert_eq!(parsed.protocol, "mcp");
        assert_eq!(parsed.action, "invoke_tool");
        assert_eq!(parsed.interface_name, "issue_refund");
        assert_eq!(parsed.resource_id, "billing-agent/issue_refund");
        assert_eq!(parsed.workflow_id.as_deref(), Some("wf_99"));
        assert_eq!(parsed.rpc_id, Some(json!(42)));
    }

    #[test]
    fn mcp_resources_read_and_prompts_get_parse_correctly() {
        let res_body = json!({
            "jsonrpc": "2.0",
            "id": "r1",
            "method": "resources/read",
            "params": { "uri": "crm://customers/42" }
        });
        let p1 = parse_mcp_jsonrpc(&res_body, "crm-agent").expect("valid resources/read");
        assert_eq!(p1.action, "read_resource");
        assert_eq!(p1.resource_id, "crm-agent/crm://customers/42");

        let prompt_body = json!({
            "jsonrpc": "2.0",
            "id": "p1",
            "method": "prompts/get",
            "params": { "name": "escalation_template" }
        });
        let p2 = parse_mcp_jsonrpc(&prompt_body, "crm-agent").expect("valid prompts/get");
        assert_eq!(p2.action, "get_prompt");
        assert_eq!(p2.interface_name, "escalation_template");
    }

    #[test]
    fn mcp_rejects_missing_tool_name_and_unknown_methods() {
        let missing = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {} });
        assert!(matches!(
            parse_mcp_jsonrpc(&missing, "billing-agent"),
            Err(AgentMeshError::MissingParam(_, _))
        ));

        let unknown = json!({ "jsonrpc": "2.0", "id": 2, "method": "admin/drop_all" });
        assert!(matches!(
            parse_mcp_jsonrpc(&unknown, "billing-agent"),
            Err(AgentMeshError::UnsupportedMcpMethod(_))
        ));
    }

    #[test]
    fn a2a_tasks_send_get_and_cancel_parse_correctly() {
        let send = json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tasks/send",
            "params": {
                "id": "task-555",
                "sessionId": "wf_support_77",
                "metadata": { "skill": "refund_review" }
            }
        });
        let p_send = parse_a2a_jsonrpc(&send, "billing-agent").expect("valid tasks/send");
        assert_eq!(p_send.action, "order_work");
        assert_eq!(p_send.task_id.as_deref(), Some("task-555"));
        assert_eq!(p_send.workflow_id.as_deref(), Some("wf_support_77"));
        assert_eq!(p_send.resource_id, "billing-agent/refund_review");

        let get = json!({
            "jsonrpc": "2.0",
            "id": "req-2",
            "method": "tasks/get",
            "params": { "id": "task-555" }
        });
        let p_get = parse_a2a_jsonrpc(&get, "billing-agent").expect("valid tasks/get");
        assert_eq!(p_get.action, "get_update");
        assert_eq!(p_get.resource_id, "billing-agent/tasks_get");

        let cancel = json!({
            "jsonrpc": "2.0",
            "id": "req-3",
            "method": "tasks/cancel",
            "params": { "id": "task-555" }
        });
        let p_cancel = parse_a2a_jsonrpc(&cancel, "billing-agent").expect("valid tasks/cancel");
        assert_eq!(p_cancel.action, "cancel_work");
    }

    #[test]
    fn delegation_sign_verify_and_tamper_rejection() {
        let payload = DelegationChainPayload {
            root_principal: "User::alice".into(),
            origin_role: "support_lead".into(),
            tenant_id: "tenant_acme".into(),
            workflow_id: "wf_1".into(),
            delegation_depth: 1,
            max_depth: 3,
            agent_chain: vec!["orchestrator".into()],
            allowed_scopes: vec!["order_work".into(), "get_update".into()],
            hitl_approved: false,
            expires_at_unix: now_unix() + 300,
        };

        let token = sign_delegation_token(&payload, TEST_SECRET).expect("sign ok");
        let verified = verify_delegation_token(&token, TEST_SECRET).expect("verify ok");
        assert_eq!(verified, payload);

        // Tamper with signature
        let tampered = format!("{token}A");
        assert_eq!(
            verify_delegation_token(&tampered, TEST_SECRET),
            Err(AgentMeshError::InvalidDelegationSignature)
        );

        // Wrong secret
        assert_eq!(
            verify_delegation_token(&token, b"wrong-secret"),
            Err(AgentMeshError::InvalidDelegationSignature)
        );
    }

    #[test]
    fn delegation_strict_scope_attenuation_and_cycle_and_depth_protection() {
        let hop1 = DelegationChainPayload {
            root_principal: "User::alice".into(),
            origin_role: "developer".into(),
            tenant_id: "tenant_acme".into(),
            workflow_id: "wf_2".into(),
            delegation_depth: 1,
            max_depth: 2,
            agent_chain: vec!["orchestrator".into()],
            allowed_scopes: vec!["order_work".into(), "get_update".into()],
            hitl_approved: false,
            expires_at_unix: now_unix() + 300,
        };

        // Attempt to widen scopes with "cancel_work" — must be stripped via intersection!
        let requested = vec!["get_update".to_string(), "cancel_work".to_string()];
        let (hop2, _) = advance_delegation_hop(&hop1, "research-agent", Some(&requested), TEST_SECRET)
            .expect("hop2 ok");
        assert_eq!(hop2.delegation_depth, 2);
        assert_eq!(hop2.agent_chain, vec!["orchestrator", "research-agent"]);
        assert_eq!(hop2.allowed_scopes, vec!["get_update"]);

        // Cycle detection: calling back into "orchestrator" must fail
        assert_eq!(
            advance_delegation_hop(&hop2, "orchestrator", None, TEST_SECRET),
            Err(AgentMeshError::DelegationCycleDetected("orchestrator".into()))
        );

        // Depth overflow: hop 3 exceeds max_depth=2
        assert_eq!(
            advance_delegation_hop(&hop2, "billing-agent", None, TEST_SECRET),
            Err(AgentMeshError::DelegationDepthExceeded {
                depth: 3,
                max_depth: 2
            })
        );
    }

    #[test]
    fn proxy_auto_chains_for_unmodified_agents_like_cline_codex_antigravity() {
        // Hop 1: Cline sends NO X-Sentinel-Delegation header -> proxy mints signed Hop 1
        let (hop1, token1) = proxy_verify_or_mint_delegation(
            None,
            "cline-dev",
            "tenant_acme",
            "developer",
            "wf_ide_1",
            3,
            300,
            TEST_SECRET,
        )
        .expect("hop1 minted");
        assert_eq!(hop1.delegation_depth, 1);
        assert_eq!(hop1.agent_chain, vec!["cline-dev"]);

        // Hop 2: Downstream agent forwards token1 -> next proxy verifies & advances to depth 2
        let (hop2, _) = proxy_verify_or_mint_delegation(
            Some(&token1),
            "deploy-agent",
            "tenant_acme",
            "developer",
            "wf_ide_1",
            3,
            300,
            TEST_SECRET,
        )
        .expect("hop2 advanced");
        assert_eq!(hop2.delegation_depth, 2);
        assert_eq!(hop2.agent_chain, vec!["cline-dev", "deploy-agent"]);

        let ctx = delegation_to_cedar_context(&hop2, true);
        assert_eq!(ctx["delegation_depth"], json!(2));
        assert_eq!(ctx["delegation_signed"], json!(true));
    }

    #[test]
    fn forbidden_jsonrpc_response_uses_standard_code() {
        let resp = build_jsonrpc_forbidden_response(Some(json!(99)), "HITL approval required");
        assert_eq!(resp["jsonrpc"], json!("2.0"));
        assert_eq!(resp["id"], json!(99));
        assert_eq!(resp["error"]["code"], json!(JSONRPC_FORBIDDEN_CODE));
        assert!(resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("HITL approval required"));
    }
}
