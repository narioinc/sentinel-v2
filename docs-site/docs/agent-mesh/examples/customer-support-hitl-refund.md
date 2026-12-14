---
id: customer-support-hitl-refund
title: "Example 1: AI Customer Support Mesh with HITL Refund Gate"
sidebar_label: Customer Support & HITL Refund Gate
---

# Example 1: AI Customer Support Mesh with HITL Refund Gate

## Scenario Overview

An enterprise SaaS support desk deploys a multi-agent mesh to resolve customer tickets automatically:
- **`support-orchestrator`** (A2A, `orchestrator`) receives incoming tickets and coordinates specialist agents.
- **`research-agent`** (A2A, `specialist`) searches internal knowledge bases and ticket history.
- **`billing-agent`** (MCP, `specialist`) exposes two tools: `get_invoice` (read-only) and `issue_refund` (external financial side effect — **must require Human-in-the-Loop approval** and an `admin` or `finance_lead` origin role).
- **`external-webhook-bot`** (HTTP, `external`, `untrusted`) is a partner notification bot that must **never** be able to trigger side-effect tools like `issue_refund`, even if a misconfigured `permit` rule exists.

```mermaid
flowchart LR
    Orch["support-orchestrator\n(orchestrator · A2A · internal)"] -->|"order_work, get_update\n(same-tenant, workflow-scoped, depth <= 2)"| Res["research-agent\n(specialist · A2A · internal)"]
    Orch -->|"invoke_tool: get_invoice"| Bill["billing-agent\n(specialist · MCP · internal)"]
    Orch -.->|"invoke_tool: issue_refund\n(HITL + admin/finance_lead ONLY)"| Bill
    Ext["external-webhook-bot\n(external · HTTP · untrusted)"] -.->|"DENIED by untrusted\nside-effects guardrail"| Bill
```

---

## Step 1: Agent Settings

| Agent ID | Tier | Protocol | Trust Level | Identity Mode | Exposed Interfaces | Side Effects? |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `support-orchestrator` | `orchestrator` | `a2a` | `internal` | `sentinel_m2m_key` | `tasks_send` | No |
| `research-agent` | `specialist` | `a2a` | `internal` | `oidc_jwt` | `tasks_send`, `tasks_get` | No |
| `billing-agent` | `specialist` | `mcp` | `internal` | `mtls_spiffe` | `get_invoice` (No), `issue_refund` (**Yes**, `critical`) | **Yes** (`issue_refund`) |
| `external-webhook-bot` | `external` | `http` | `untrusted` | `sentinel_m2m_key` | `notify` | Yes |

### Create the Application & Register All 4 Agents

```bash
export SENTINEL_URL="http://localhost:8080"
export ADMIN_KEY="your-platform-admin-key"
export APP_ID="app_support_mesh"

# 1. Create the application
curl -s -X POST "$SENTINEL_URL/api/v1/admin/apps" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"appId\":\"$APP_ID\",\"namespace\":\"SupportAgentMesh\",\"displayName\":\"AI Support Agent Mesh\"}"

# 2. Register support-orchestrator
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"support-orchestrator","displayName":"Support Orchestrator","tier":"orchestrator","protocol":"a2a","trustLevel":"internal","identityMode":"sentinel_m2m_key","interfaces":[{"name":"tasks_send","protocol":"a2a","hasExternalSideEffects":false,"sensitivity":"low"}]}'

# 3. Register research-agent
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"research-agent","displayName":"Research Agent","tier":"specialist","protocol":"a2a","trustLevel":"internal","identityMode":"oidc_jwt","interfaces":[{"name":"tasks_send","protocol":"a2a","hasExternalSideEffects":false,"sensitivity":"low"},{"name":"tasks_get","protocol":"a2a","hasExternalSideEffects":false,"sensitivity":"low"}]}'

# 4. Register billing-agent (MCP with side-effect issue_refund tool)
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"billing-agent","displayName":"Billing MCP Agent","tier":"specialist","protocol":"mcp","trustLevel":"internal","identityMode":"mtls_spiffe","interfaces":[{"name":"get_invoice","protocol":"mcp","hasExternalSideEffects":false,"sensitivity":"medium"},{"name":"issue_refund","protocol":"mcp","hasExternalSideEffects":true,"sensitivity":"critical"}]}'

# 5. Register external-webhook-bot (untrusted)
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"external-webhook-bot","displayName":"External Partner Bot","tier":"external","protocol":"http","trustLevel":"untrusted","identityMode":"sentinel_m2m_key","interfaces":[{"name":"notify","protocol":"http","hasExternalSideEffects":true,"sensitivity":"high"}]}'
```

---

## Step 2: Configure Rules, Guardrails & Publish

Keep all 6 default **Global Guardrails** enabled (`maxGlobalDelegationDepth: 3`, `blockSelfInvocationLoops: true`, `blockCrossTenantCalls: true`, `blockUntrustedSideEffects: true`, `requireSignedDelegationChain: true`, `defaultDenyUnregisteredAgents: true`), add the 3 rules, and publish:

```bash
# Rule 1: Any orchestrator can dispatch & poll research-agent within the same tenant & workflow
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-orch-research","name":"Orchestrators dispatch & poll research-agent","effect":"permit","sourceType":"tier","sourceId":"orchestrator","targetAgentId":"research-agent","targetInterfaces":["tasks_send","tasks_get"],"actions":["order_work","get_update","check_completion"],"conditions":{"sameTenantOnly":true,"workflowScoped":true,"maxDelegationDepth":2}}'

# Rule 2: support-orchestrator can call billing-agent/issue_refund ONLY with HITL + admin/finance_lead origin
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-orch-refund-hitl","name":"Refund requires HITL & admin origin","effect":"permit","sourceType":"agent","sourceId":"support-orchestrator","targetAgentId":"billing-agent","targetInterfaces":["issue_refund"],"actions":["invoke_tool"],"conditions":{"sameTenantOnly":true,"maxDelegationDepth":2,"allowedOriginRoles":["admin","finance_lead"],"requireHitlApproval":true}}'

# Rule 3: Intentionally misconfigured permit for external-webhook-bot (to prove the untrusted guardrail overrides it!)
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-ext-misconfig","name":"Misconfigured external refund permit","effect":"permit","sourceType":"agent","sourceId":"external-webhook-bot","targetAgentId":"billing-agent","targetInterfaces":["issue_refund"],"actions":["invoke_tool"],"conditions":{"sameTenantOnly":true}}'

# Publish compiled Cedar schema & policies to Sentinel Policy Store
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/publish" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"changeNotes":"AI Support Mesh v1"}'
```

### How the Compiled Cedar Policies Work
- **`mesh-guardrail-untrusted-side-effects`** (`forbid`): Because Cedar is *forbid-overrides-permit*, even though `r-ext-misconfig` permits `external-webhook-bot`, this guardrail unconditionally blocks any `untrusted` agent from calling `issue_refund` (`has_external_side_effects == true`).
- **`mesh-rule-r-orch-research`** (`permit`): Uses `principal in SupportAgentMesh::AgentGroup::"tier:orchestrator"` so any orchestrator automatically inherits research dispatch rights without per-agent boilerplate, constrained to `principal.tenant_id == resource.tenant_id` and `context.workflow_id == resource.assigned_workflow_id`.
- **`mesh-rule-r-orch-refund-hitl`** (`permit`): Requires BOTH `["admin", "finance_lead"].contains(context.origin_role)` AND `context.hitl_approved == true`.

---

## Step 3: Test It Out & What to Expect

### Test A — Normal Research Dispatch (Expected: `ALLOW`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"support-orchestrator","targetAgentId":"research-agent","targetInterface":"tasks_send","action":"order_work","tenantId":"tenant_acme","targetTenantId":"tenant_acme","workflowId":"wf_100","targetWorkflowId":"wf_100","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected Output**:
```json
{
  "decision": "ALLOW",
  "matchedPolicyIds": ["mesh-rule-r-orch-research"]
}
```

### Test B — Cross-Tenant Leakage Attempt (Expected: `DENY`)
Change `"targetTenantId"` to `"tenant_globex"`:
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"support-orchestrator","targetAgentId":"research-agent","targetInterface":"tasks_send","action":"order_work","tenantId":"tenant_acme","targetTenantId":"tenant_globex","workflowId":"wf_100","targetWorkflowId":"wf_100","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected Output**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-cross-tenant-isolation"]`.

### Test C — Autonomous Refund Without Human Approval (Expected: `DENY`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"support-orchestrator","targetAgentId":"billing-agent","targetInterface":"issue_refund","action":"invoke_tool","originRole":"admin","hitlApproved":false,"useDraftMesh":false}'
```
**Expected Output**: `"decision": "DENY"`, `"matchedPolicyIds": []` (Default Deny because `hitl_approved == false`).

### Test D — Refund After Human Approval + Admin Origin (Expected: `ALLOW`)
Re-run Test C with `"hitlApproved": true`.  
**Expected Output**: `"decision": "ALLOW"`, `"matchedPolicyIds": ["mesh-rule-r-orch-refund-hitl"]`.

### Test E — Untrusted External Bot Blocked Despite Permit Rule (Expected: `DENY`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"external-webhook-bot","targetAgentId":"billing-agent","targetInterface":"issue_refund","action":"invoke_tool","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected Output**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-untrusted-side-effects"]`.
