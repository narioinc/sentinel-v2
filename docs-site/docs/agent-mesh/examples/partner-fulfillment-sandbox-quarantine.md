---
id: partner-fulfillment-sandbox-quarantine
title: "Example 3: Multi-Tenant Partner Sandbox & Emergency Quarantine"
sidebar_label: Partner Sandbox & Quarantine
---

# Example 3: Multi-Tenant Partner Sandbox & Emergency Quarantine

## Scenario Overview

A logistics platform lets third-party partner AI agents check shipment status over A2A while isolating tenants and protecting destructive warehouse operations:
- **`partner-order-bot`** (`external`, `a2a`, `untrusted`) is permitted **only** to poll `fulfillment-agent/tasks_get` (`get_update`, `check_completion`) for its own tenant and workflow.
- **`fulfillment-agent`** (`specialist`, `a2a`, `internal`) exposes `tasks_get` (read-only) and `cancel_shipment` (`hasExternalSideEffects: true`).
- All multi-hop calls require a cryptographically signed `X-Sentinel-Delegation` header (`requireSignedDelegationChain: true`).
- If a partner's credentials leak or the bot begins probing unauthorized interfaces, an admin triggers **1-Click Emergency Quarantine** (`status: suspended`), cutting off all calls cluster-wide in `< 50 ms`.

```mermaid
flowchart LR
    Partner["partner-order-bot\n(external · A2A · untrusted)"] -->|"get_update, check_completion\n(same-tenant, signed delegation)"| Fulfill["fulfillment-agent\n(specialist · A2A · internal)"]
    Partner -.->|"cancel_shipment\n(BLOCKED: untrusted side effects)"| Fulfill
    SOC["Security Admin"] -.->|"1-Click Quarantine\n(status: suspended)"| Partner
```

---

## Step 1: Agent Settings

| Agent ID | Tier | Protocol | Trust Level | Identity Mode | Exposed Interfaces | Side Effects? |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `partner-order-bot` | `external` | `a2a` | `untrusted` | `oidc_jwt` | `partner_callback` | No |
| `fulfillment-agent` | `specialist` | `a2a` | `internal` | `mtls_spiffe` | `tasks_get` (No), `cancel_shipment` (**Yes**, `high`) | **Yes** (`cancel_shipment`) |

### Create App, Register Agents, Add Rules & Publish

```bash
export SENTINEL_URL="http://localhost:8080"
export ADMIN_KEY="your-platform-admin-key"
export APP_ID="app_logistics_mesh"

curl -s -X POST "$SENTINEL_URL/api/v1/admin/apps" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"appId\":\"$APP_ID\",\"namespace\":\"LogisticsAgentMesh\",\"displayName\":\"Partner Fulfillment Mesh\"}"

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"partner-order-bot","displayName":"Partner Order Bot","tier":"external","protocol":"a2a","trustLevel":"untrusted","identityMode":"oidc_jwt","interfaces":[{"name":"partner_callback","protocol":"a2a","hasExternalSideEffects":false,"sensitivity":"low"}]}'

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"fulfillment-agent","displayName":"Fulfillment A2A Agent","tier":"specialist","protocol":"a2a","trustLevel":"internal","identityMode":"mtls_spiffe","interfaces":[{"name":"tasks_get","protocol":"a2a","hasExternalSideEffects":false,"sensitivity":"low"},{"name":"cancel_shipment","protocol":"a2a","hasExternalSideEffects":true,"sensitivity":"high"}]}'

# Rule: Partner bot can ONLY poll shipment status for its own tenant & workflow
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-partner-poll","name":"Partner read-only shipment status","effect":"permit","sourceType":"agent","sourceId":"partner-order-bot","targetAgentId":"fulfillment-agent","targetInterfaces":["tasks_get"],"actions":["get_update","check_completion"],"conditions":{"sameTenantOnly":true,"workflowScoped":true,"maxDelegationDepth":2}}'

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/publish" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"changeNotes":"Partner Sandbox v1"}'
```

---

## Step 2: Test It Out & What to Expect

### Test A — Legitimate Signed Status Poll (Expected: `ALLOW`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"partner-order-bot","targetAgentId":"fulfillment-agent","targetInterface":"tasks_get","action":"get_update","tenantId":"tenant_partner_a","targetTenantId":"tenant_partner_a","workflowId":"wf_ship_88","targetWorkflowId":"wf_ship_88","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected**: `"decision": "ALLOW"`, `"matchedPolicyIds": ["mesh-rule-r-partner-poll"]`.

### Test B — Unsigned Multi-Hop Call (Expected: `DENY`)
Re-run Test A with `"delegationSigned": false`.  
**Expected**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-signed-delegation"]`.

### Test C — Attempt to Cancel Shipment (Expected: `DENY`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"partner-order-bot","targetAgentId":"fulfillment-agent","targetInterface":"cancel_shipment","action":"cancel_work","tenantId":"tenant_partner_a","targetTenantId":"tenant_partner_a","workflowId":"wf_ship_88","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-untrusted-side-effects"]`.

### Test D — Emergency Quarantine & Verification (Expected: Instant `DENY`)
```bash
# 1. Quarantine partner-order-bot (or click "Quarantine" in Admin Console -> Agent Mesh)
curl -s -X PUT "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents/partner-order-bot/status" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{"status":"suspended"}'

# 2. Publish to push the quarantine forbid across all PDPs (< 50 ms)
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/publish" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{"changeNotes":"Emergency quarantine partner-order-bot"}'

# 3. Re-run Test A (previously ALLOWED!) -> Now DENIED!
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"partner-order-bot","targetAgentId":"fulfillment-agent","targetInterface":"tasks_get","action":"get_update","tenantId":"tenant_partner_a","targetTenantId":"tenant_partner_a","workflowId":"wf_ship_88","targetWorkflowId":"wf_ship_88","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-suspended-caller"]`.

### Test E — Reactivate After Incident Resolution (Expected: `ALLOW` Restored)
Set `status` back to `"active"`, republish, and re-run Test A — `"decision"` immediately returns `"ALLOW"`.
