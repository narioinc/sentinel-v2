---
id: quickstart-and-enrollment
title: Quickstart & Agent Identity Enrollment
sidebar_label: Quickstart & Enrollment
---

# Quickstart & Agent Identity Enrollment

Bringing an AI agent into a **Sentinel Agent Mesh** follows a clean 4-step lifecycle: **Register → Bind Identity → Attach Enforcement → Publish Policy**.

```text
1. REGISTER (Control Plane)     2. BIND IDENTITY (AuthN)          3. ATTACH TO MESH (PEP)         4. PUBLISH (Live Enforcement)
───────────────────────────     ────────────────────────          ───────────────────────         ─────────────────────────────
Register agent + interfaces     Choose 1 of 3 identity modes:     Inbound protection:             Compile Mesh -> Cedar Policy
- agentId: "billing-agent"      - Mode A: Sentinel M2M API Key    - Sidecar: sentinel-proxy       - Activates across all PDPs
- tier: "specialist"            - Mode B: IdP OAuth 2.1 JWT       - Or in-process Sentinel SDK    - Default-deny for unknown
- protocol: "mcp" / "a2a"       - Mode C: mTLS / SPIFFE ID                                          agents & unapproved edges
```

---

## Step 1: Register Agents & Exposed Interfaces

Register each agent participating in your mesh via the Admin Console (**Agent Mesh → Agents & Enrollment**) or the Control Plane REST API:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/agents \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "agentId": "billing-agent",
    "displayName": "Billing Specialist (MCP)",
    "tier": "specialist",
    "protocol": "mcp",
    "trustLevel": "internal",
    "identityMode": "sentinel_m2m_key",
    "principalId": "billing-agent",
    "interfaces": [
      { "name": "get_invoice", "protocol": "mcp", "hasExternalSideEffects": false, "sensitivity": "medium" },
      { "name": "issue_refund", "protocol": "mcp", "hasExternalSideEffects": true, "sensitivity": "critical" }
    ]
  }'
```

### Agent Tiers
| Tier | Typical Role | Cedar Group Membership |
| :--- | :--- | :--- |
| `orchestrator` | Plans workflows, dispatches work, polls specialist agents | `AgentGroup::"tier:orchestrator"` |
| `specialist` | Domain experts (billing, CRM, DevOps, research) | `AgentGroup::"tier:specialist"` |
| `worker` | Narrow task runners and stateless tool servers | `AgentGroup::"tier:worker"` |
| `external` | Partner or third-party agents (usually `trustLevel: untrusted`) | `AgentGroup::"tier:external"` |

---

## Step 2: Identity Enrollment (3 Supported Modes)

Sentinel separates **Authentication** (proving which agent is calling) from **Authorization** (what that agent may invoke). Choose the enrollment mode that matches your infrastructure:

| Mode (`identityMode`) | How the Agent Authenticates | Recommended Environment |
| :--- | :--- | :--- |
| **`sentinel_m2m_key`** | Sends a Sentinel-issued `snt_live_...` key in `X-Sentinel-Agent-Key` or `Authorization: Bearer`. | Fast onboarding, dev/staging, coding agents (Antigravity, Cline, Codex, OpenCode). |
| **`oidc_jwt`** | Obtains a short-lived OAuth 2.1 `client_credentials` JWT from Keycloak / Okta / Entra ID. `sentinel-proxy` verifies via JWKS and maps `sub` → `Agent::<principalId>`. | Enterprise production with centralized IdP. |
| **`mtls_spiffe`** | Kubernetes / SPIRE injects a short-lived mTLS SVID (`spiffe://prod/ns/agents/sa/billing-agent`). `sentinel-proxy` maps the verified SAN URI → `Agent::<principalId>`. | Zero-trust Kubernetes clusters with zero static secrets. |

### 1-Click Agent M2M Key Issuance
For `sentinel_m2m_key` agents, mint a scoped `AuthorizeOnly` key directly from the Agent Mesh API:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/agents/support-orchestrator/issue-key \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{ "name": "Orchestrator Runtime Key", "lifetimeMinutes": 43200 }'
```

The response returns a **show-once** `plainTextKey` (`snt_live_...`) and links the `keyId` and `keyPrefix` onto the agent node for auditability and rotation.

---

## Step 3: Define Inter-Agent Rules & Global Guardrails

Add fine-grained rules specifying which agents or tiers can call which target interfaces and under what conditions:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/rules \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "ruleId": "r-orch-refund-hitl",
    "name": "Orchestrator refund requires HITL & admin origin",
    "effect": "permit",
    "sourceType": "agent",
    "sourceId": "support-orchestrator",
    "targetAgentId": "billing-agent",
    "targetInterfaces": ["issue_refund"],
    "actions": ["invoke_tool"],
    "conditions": {
      "sameTenantOnly": true,
      "workflowScoped": false,
      "maxDelegationDepth": 2,
      "allowedOriginRoles": ["admin", "finance_lead"],
      "requireHitlApproval": true
    }
  }'
```

### Global Guardrails (`PUT /agent-mesh/guardrails`)
Enabled by default on every mesh:
- **`maxGlobalDelegationDepth`** (default `3`): Emits `forbid` when `context.delegation_depth > N`.
- **`blockSelfInvocationLoops`** (default `true`): Blocks self-calls (`principal.agent_id == resource.owner_agent_id`) and multi-hop cycles in `agent_chain`.
- **`blockCrossTenantCalls`** (default `true`): Blocks any call where `principal.tenant_id != resource.tenant_id`.
- **`blockUntrustedSideEffects`** (default `true`): Blocks any agent with `trustLevel: untrusted` from invoking interfaces marked `hasExternalSideEffects: true`.
- **`requireSignedDelegationChain`** (default `true`): Rejects multi-hop calls (`delegation_depth > 0`) lacking a valid HMAC-SHA256 `X-Sentinel-Delegation` signature.
- **`defaultDenyUnregisteredAgents`** (default `true`): Explicitly forbids any calling agent not present in the Agent Registry.

---

## Step 4: Simulate, Compile & Publish

Test any inter-agent call *before* publishing using the live Cedar `Explain` simulator:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/simulate \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "callingAgentId": "support-orchestrator",
    "targetAgentId": "billing-agent",
    "targetInterface": "issue_refund",
    "action": "invoke_tool",
    "tenantId": "tenant_acme",
    "originRole": "admin",
    "delegationDepth": 1,
    "hitlApproved": false,
    "delegationSigned": true
  }'
# -> { "decision": "DENY", "matchedPolicyIds": [], ... }
```

When satisfied, compile and publish the mesh to Sentinel's Policy Store:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/publish \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{ "changeNotes": "Initial AI Support Agent Mesh v1" }'
```

---

## Emergency Quarantine (Suspend an Agent)

If an agent is compromised or misbehaving, quarantine it immediately:

```bash
curl -X PUT http://localhost:8080/api/v1/apps/app_ai_mesh/agent-mesh/agents/research-agent/status \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{ "status": "suspended" }'
```

Publishing emits `mesh-guardrail-suspended-caller` and `mesh-guardrail-suspended-target` `forbid` rules, blocking both outbound and inbound traffic for that agent across all PDPs in under `50 ms`.

---

## Control Plane API Reference

All endpoints live under `/api/v1/apps/{appId}/agent-mesh`:

| Method & Path | Permission Required | Description |
| :--- | :--- | :--- |
| `GET /` | `policies:read` | Fetch full mesh state (agents, rules, guardrails, drift status) |
| `POST /agents` | `policies:write` | Register or update an agent and its interfaces |
| `PUT /agents/{agentId}/status` | `policies:write` | Switch agent status between `active` and `suspended` (Quarantine) |
| `DELETE /agents/{agentId}` | `policies:write` | Remove an agent from the mesh |
| `POST /agents/{agentId}/issue-key` | `keys:create` | Mint a scoped Sentinel M2M API Key linked to the agent |
| `GET /agents/{agentId}/proxy-config` | `policies:read` | Generate a ready-to-deploy `sentinel-proxy.yaml` for the agent |
| `POST /rules` | `policies:write` | Create or update a directed inter-agent authorization rule |
| `DELETE /rules/{ruleId}` | `policies:write` | Delete an authorization rule |
| `PUT /guardrails` | `policies:write` | Update global deterministic Cedar `forbid` guardrails |
| `POST /compile` | `policies:read` | Dry-run compile returning Cedar schema, policies, and warnings |
| `POST /publish` | `policies:activate` | Compile & publish to Policy Store (routes to 4-Eyes if enabled) |
| `POST /simulate` | `authorize:explain` | Simulate an inter-agent call with full Cedar Explain diagnostics |
