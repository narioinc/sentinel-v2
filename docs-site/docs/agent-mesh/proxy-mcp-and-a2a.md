---
id: proxy-mcp-and-a2a
title: MCP & A2A Sidecar Proxy Enforcement
sidebar_label: MCP & A2A Proxy Guide
---

# MCP & A2A Protocol Enforcement in `sentinel-proxy`

`sentinel-proxy` includes native Rust protocol parsers (`src/agent_mesh.rs`) for **MCP (Model Context Protocol)** and **Google A2A (Agent-to-Agent Protocol)** over JSON-RPC 2.0, plus built-in **HMAC-SHA256 verification and proxy-managed chaining** for `X-Sentinel-Delegation` headers.

---

## 1. MCP (Model Context Protocol) Mapping

When a route is configured with `protocol: mcp`, `sentinel-proxy` inspects the JSON-RPC 2.0 request body before forwarding:

| MCP JSON-RPC Method | Sentinel Action | Sentinel `AgentInterface` Resource ID |
| :--- | :--- | :--- |
| `tools/call` (`params.name`) | `invoke_tool` | `<target_agent_id>/<params.name>` |
| `resources/read` (`params.uri`) | `read_resource` | `<target_agent_id>/<params.uri>` |
| `prompts/get` (`params.name`) | `get_prompt` | `<target_agent_id>/<params.name>` |
| `tools/list`, `resources/list`, `prompts/list`, `initialize` | `list_capabilities` | `<target_agent_id>/<method>` |
| `notifications/*` | `list_capabilities` | `<target_agent_id>/<method>` |
| *Any unknown / malformed method* | **Fail-Closed Deny** | Returns JSON-RPC `-32003` Forbidden |

Optional workflow correlation is automatically extracted from `params._meta.workflow_id`.

---

## 2. A2A (Agent-to-Agent Protocol) Mapping

When a route is configured with `protocol: a2a`, `sentinel-proxy` maps standard A2A JSON-RPC methods to Sentinel's canonical agent actions:

| A2A JSON-RPC Method | Sentinel Action | Extracted Metadata |
| :--- | :--- | :--- |
| `tasks/send`, `tasks/sendSubscribe`, `message/send`, `message/stream` | `order_work` | `params.id` (task ID), `params.sessionId` / `params.metadata.workflow_id`, `params.metadata.skill` |
| `tasks/get` | `get_update` | `params.id` (task ID) |
| `tasks/cancel` | `cancel_work` | `params.id` (task ID) |
| `tasks/pushNotification/set`, `tasks/pushNotification/get` | `check_completion` | `params.id` |
| `agent/authenticatedExtendedCard` | `list_capabilities` | Target agent card |

---

## 3. Complete `sentinel-proxy.yaml` Example (Dual A2A + MCP Agent)

You can auto-generate this configuration per agent from the Admin Console (**Agent Mesh → Agents & Enrollment → Proxy YAML**) or `GET /api/v1/apps/{appId}/agent-mesh/agents/{agentId}/proxy-config`:

```yaml
server:
  listen: "0.0.0.0:8443"

sentinel:
  pdp_url: "${SENTINEL_PDP_URL:-http://sentinel-api:8080}"
  app_id: "app_ai_mesh"
  policy_id: "default"
  api_key_env: "SENTINEL_PROXY_API_KEY"
  fail_closed: true

identity:
  mode: header_api_key # or jwt_bearer | mtls_spiffe
  principal_type: "Agent"
  agent_id_header: "X-Sentinel-Agent-Id"

routes:
  # Protect the agent's A2A task orchestration endpoint
  - match:
      path_prefix: "/a2a"
      methods: ["POST"]
    protocol: a2a
    agent_id: "billing-agent"
    upstream: "http://127.0.0.1:8080"
    delegation:
      verify_signature: true
      auto_chain_for_unmodified_agents: true
      hmac_secret_env: "SENTINEL_DELEGATION_SECRET"

  # Protect the agent's MCP tool endpoint
  - match:
      path_prefix: "/mcp"
      methods: ["POST"]
    protocol: mcp
    agent_id: "billing-agent"
    upstream: "http://127.0.0.1:8080"
    delegation:
      verify_signature: true
      auto_chain_for_unmodified_agents: true
      hmac_secret_env: "SENTINEL_DELEGATION_SECRET"
```

---

## 4. `X-Sentinel-Delegation` Verification & Auto-Chaining

`sentinel-proxy` uses the exact same wire format as all 5 Sentinel SDKs:

```text
X-Sentinel-Delegation: <base64url(payload_json)>.<base64url(hmac_sha256(secret, payload_b64))>
```

On every inbound request:
1. **If `X-Sentinel-Delegation` is present**:
   - Performs constant-time HMAC-SHA256 verification.
   - Rejects expired tokens (`now > expires_at_unix`), depth overflows (`delegation_depth > max_depth`), and cycles (`calling_agent` already in `agent_chain`).
   - Advances the hop (`delegation_depth + 1`, appends `calling_agent`) and forwards the re-signed header upstream.
2. **If `X-Sentinel-Delegation` is absent** and `auto_chain_for_unmodified_agents: true`:
   - Mints Hop 1 (`delegation_depth: 1`, `agent_chain: [calling_agent]`) on behalf of unmodified agents (Antigravity, Cline, Codex, OpenCode) so downstream agents always receive a verifiable, signed delegation chain.
3. **Cedar Context Injection**:
   - Injects `workflow_id`, `delegation_depth`, `origin_role`, `hitl_approved`, `delegation_signed`, `root_principal`, `agent_chain`, and `allowed_scopes` directly into the `CheckCan` request sent to Sentinel PDP.
