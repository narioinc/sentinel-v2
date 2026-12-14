---
id: autonomous-devops-release-pipeline
title: "Example 2: Autonomous DevOps & Release Pipeline (Antigravity / Cline / Codex)"
sidebar_label: Autonomous DevOps Release Pipeline
---

# Example 2: Autonomous DevOps & Release Pipeline (Antigravity / Cline / Codex)

## Scenario Overview

An engineering organization connects developer coding agents (**Antigravity**, **Cline**, **Codex CLI**, **OpenCode**) to internal CI and deployment MCP agents behind **`sentinel-proxy`**:
- **`antigravity-swe`** (`orchestrator`, `mcp`, `internal`) can freely run tests (`ci-test-agent/run_tests`), check deployment status (`deploy-agent/get_status`), and deploy to staging (`deploy-agent/deploy_staging`).
- **`deploy-agent/promote_to_prod`** is marked `hasExternalSideEffects: true` (`critical`) and requires `origin_role == "release_manager"` **AND** `hitl_approved == true`.
- Even if a malicious dependency README or GitHub issue prompt-injects the coding agent into calling `promote_to_prod`, **`sentinel-proxy` blocks the call before it reaches `deploy-agent`** and returns a clean JSON-RPC `-32003` message.

```mermaid
flowchart LR
    IDE["antigravity-swe / cline-dev\n(orchestrator · MCP · M2M Key)"] -->|"invoke_tool: run_tests"| CI["ci-test-agent\n(worker · MCP)"]
    IDE -->|"invoke_tool: deploy_staging\nget_update: get_status"| Dep["deploy-agent\n(specialist · MCP)"]
    IDE -.->|"invoke_tool: promote_to_prod\n(release_manager + HITL ONLY)"| Dep
```

---

## Step 1: Agent Settings

| Agent ID | Tier | Protocol | Trust Level | Identity Mode | Exposed Interfaces | Side Effects? |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `antigravity-swe` | `orchestrator` | `mcp` | `internal` | `sentinel_m2m_key` | `ide_session` | No |
| `ci-test-agent` | `worker` | `mcp` | `internal` | `mtls_spiffe` | `run_tests`, `get_logs` | No |
| `deploy-agent` | `specialist` | `mcp` | `internal` | `mtls_spiffe` | `get_status` (No), `deploy_staging` (Yes, `medium`), `promote_to_prod` (**Yes**, `critical`) | **Yes** |

### Register Agents, Rules & Guardrails

```bash
export SENTINEL_URL="http://localhost:8080"
export ADMIN_KEY="your-platform-admin-key"
export APP_ID="app_devops_mesh"

curl -s -X POST "$SENTINEL_URL/api/v1/admin/apps" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"appId\":\"$APP_ID\",\"namespace\":\"DevOpsAgentMesh\",\"displayName\":\"Autonomous DevOps Mesh\"}"

# Register agents
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"antigravity-swe","displayName":"Antigravity SWE Agent","tier":"orchestrator","protocol":"mcp","trustLevel":"internal","identityMode":"sentinel_m2m_key","interfaces":[{"name":"ide_session","protocol":"mcp","hasExternalSideEffects":false,"sensitivity":"low"}]}'

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"ci-test-agent","displayName":"CI Test Runner (MCP)","tier":"worker","protocol":"mcp","trustLevel":"internal","identityMode":"mtls_spiffe","interfaces":[{"name":"run_tests","protocol":"mcp","hasExternalSideEffects":false,"sensitivity":"low"},{"name":"get_logs","protocol":"mcp","hasExternalSideEffects":false,"sensitivity":"low"}]}'

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"agentId":"deploy-agent","displayName":"Release Deploy Agent (MCP)","tier":"specialist","protocol":"mcp","trustLevel":"internal","identityMode":"mtls_spiffe","interfaces":[{"name":"get_status","protocol":"mcp","hasExternalSideEffects":false,"sensitivity":"low"},{"name":"deploy_staging","protocol":"mcp","hasExternalSideEffects":true,"sensitivity":"medium"},{"name":"promote_to_prod","protocol":"mcp","hasExternalSideEffects":true,"sensitivity":"critical"}]}'

# Set stricter global max depth = 2 for DevOps pipeline
curl -s -X PUT "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/guardrails" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"maxGlobalDelegationDepth":2,"blockSelfInvocationLoops":true,"blockCrossTenantCalls":true,"blockUntrustedSideEffects":true,"requireSignedDelegationChain":true,"defaultDenyUnregisteredAgents":true}'

# Rule 1: Coding agent can run CI tests & deploy to staging
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-swe-ci-staging","name":"SWE agents run CI and deploy staging","effect":"permit","sourceType":"agent","sourceId":"antigravity-swe","targetAgentId":"deploy-agent","targetInterfaces":["get_status","deploy_staging"],"actions":["invoke_tool","get_update","check_completion"],"conditions":{"sameTenantOnly":true,"maxDelegationDepth":2}}'

# Rule 2: Production promotion requires release_manager + HITL
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/rules" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"ruleId":"r-swe-prod-hitl","name":"Prod release requires release_manager + HITL","effect":"permit","sourceType":"agent","sourceId":"antigravity-swe","targetAgentId":"deploy-agent","targetInterfaces":["promote_to_prod"],"actions":["invoke_tool"],"conditions":{"sameTenantOnly":true,"maxDelegationDepth":1,"allowedOriginRoles":["release_manager"],"requireHitlApproval":true}}'

# Issue M2M Key for antigravity-swe & Publish
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/agents/antigravity-swe/issue-key" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{"lifetimeMinutes":43200}'

curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/publish" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{"changeNotes":"DevOps Pipeline v1"}'
```

---

## Step 2: Connect Antigravity / Cline / Codex (`mcp_config.json`)

Export `deploy-agent`'s `sentinel-proxy.yaml` via `GET /api/v1/apps/app_devops_mesh/agent-mesh/agents/deploy-agent/proxy-config`, deploy `sentinel-proxy` in front of `deploy-agent`, and point your IDE agent's MCP config at the proxy:

```json
{
  "mcpServers": {
    "deploy-agent": {
      "url": "https://sentinel-proxy.internal/mcp/deploy-agent",
      "headers": {
        "X-Sentinel-Agent-Key": "${SENTINEL_AGENT_KEY}",
        "X-Sentinel-Agent-Id": "antigravity-swe"
      }
    }
  }
}
```

---

## Step 3: Test It Out & What to Expect

### Test A — Staging Deploy by Developer (Expected: `ALLOW`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"antigravity-swe","targetAgentId":"deploy-agent","targetInterface":"deploy_staging","action":"invoke_tool","originRole":"developer","delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected**: `"decision": "ALLOW"`, `"matchedPolicyIds": ["mesh-rule-r-swe-ci-staging"]`.

### Test B — Prompt-Injected Production Promotion (Expected: `DENY`)
```bash
curl -s -X POST "$SENTINEL_URL/api/v1/apps/$APP_ID/agent-mesh/simulate" \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"callingAgentId":"antigravity-swe","targetAgentId":"deploy-agent","targetInterface":"promote_to_prod","action":"invoke_tool","originRole":"developer","hitlApproved":false,"delegationDepth":1,"delegationSigned":true,"useDraftMesh":false}'
```
**Expected**: `"decision": "DENY"`. At runtime through `sentinel-proxy`, the coding agent receives HTTP `403` with JSON-RPC error `-32003` (`"Sentinel Agent Mesh denied: ..."`), preventing the production deploy and allowing the agent to notify the engineer.

### Test C — Approved Release Manager Production Promotion (Expected: `ALLOW`)
Re-run Test B with `"originRole": "release_manager"` and `"hitlApproved": true`.  
**Expected**: `"decision": "ALLOW"`, `"matchedPolicyIds": ["mesh-rule-r-swe-prod-hitl"]`.

### Test D — Runaway Delegation Depth Overflow (Expected: `DENY`)
Re-run Test A with `"delegationDepth": 3` (exceeds `maxGlobalDelegationDepth: 2`).  
**Expected**: `"decision": "DENY"`, `"matchedPolicyIds": ["mesh-guardrail-max-delegation-depth"]`.
