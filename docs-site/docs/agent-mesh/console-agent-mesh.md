---
id: console-agent-mesh
title: Admin Console — Agent Mesh Workspace
sidebar_label: Admin Console UI & Features
---

# Admin Console: Sentinel Agent Mesh Workspace

Inside the Sentinel Admin & Developer Console, every registered application includes a dedicated **Agent Mesh** tab (available in both **Sentinel OSS** and **Sentinel Enterprise**). It gives application developers, platform engineers, and security architects a structured, visual workspace to design, enroll, simulate, compile, and publish multi-agent authorization meshes without hand-writing raw Cedar policies.

---

## Header Bar & Drift Status Indicators

At the top of the **Agent Mesh** workspace, the persistent header bar displays:
- **Protocol & Engine Badge (`A2A · MCP · Cedar Compiled`)**: Confirms that all mesh rules compile into native Sentinel Cedar policies.
- **Draft Drift Indicator (`Unpublished Draft Changes`)**: Appears in amber whenever an agent, rule, guardrail, or quarantine status has been modified since the last policy publish, ensuring operators never forget to push changes live.
- **`Refresh`**: Reloads the latest mesh state from Sentinel's Control Plane.
- **`Compile & Publish Cedar`**: Jumps directly to the **Cedar Preview & Publish** sub-tab and runs a live dry-run compilation against Sentinel's Cedar validator.

---

## 1. Interactive Topology Graph

The **Topology Graph** tab provides an instant architectural view of your entire multi-agent mesh:

![Agent Mesh Topology Graph](/img/console/17-agent-mesh-topology.png)

### Four-Column Tier Grid
Registered agents are automatically organized from left to right by operational tier:
1. **`ORCHESTRATORS`** (`AgentGroup::"tier:orchestrator"`): Planning & routing agents (e.g., `support-orchestrator`, `antigravity-swe`, `cline-dev`).
2. **`SPECIALISTS`** (`AgentGroup::"tier:specialist"`): Domain-specific A2A/MCP services (e.g., `research-agent`, `billing-agent`).
3. **`WORKERS`** (`AgentGroup::"tier:worker"`): Narrow task runners and stateless tool executors.
4. **`EXTERNALS`** (`AgentGroup::"tier:external"`): Partner or third-party agents (typically marked `untrusted`).

### Agent Card Anatomy
Each card surfaces:
- **Status Pill**: `ACTIVE` (emerald) or `SUSPENDED` (rose, with a tinted card border when quarantined).
- **Agent ID**: Monospace identifier (`support-orchestrator`) matching `Agent::"<agentId>"` in Cedar.
- **Protocol Badge**: `A2A`, `MCP`, `HTTP`, or `GRPC`.
- **Trust Level Pill**: `internal`, `partner`, or `untrusted`.
- **Identity Mode Pill**: `sentinel_m2m_key`, `oidc_jwt`, or `mtls_spiffe`.
- **Exposed Interfaces List**: Comma-separated list of A2A skills or MCP tools exposed by the agent.

### Inter-Agent Call Boundaries Panel
Directly beneath the tier grid, every directed authorization rule is rendered as a readable flow (`source → target/interfaces [actions]`):
- **Green (`PERMIT`)**: Explicitly permitted inter-agent call edge.
- **Amber (`PERMIT (HITL)`)**: Permitted **only** when `context.hitl_approved == true` (Human-in-the-Loop / JIT Break-Glass).
- **Red (`FORBID`)**: Explicit deny rule (overrides any permit).
- **Condition Chips**: Right-aligned pills indicating `Same-Tenant`, `Workflow-Scoped`, and `Max Depth N`.

---

## 2. Agents & Identity Enrollment

The **Agents & Enrollment** tab manages the full lifecycle of every agent in your mesh — from initial registration to credential issuance, sidecar config generation, and emergency quarantine.

![Agent Mesh Agents & Enrollment](/img/console/18-agent-mesh-agents.png)

### Registering an AI Agent (Field-by-Field Reference)
| Field | Purpose | Example |
| :--- | :--- | :--- |
| **Agent ID** | Unique immutable identifier used in Cedar `Agent::"<id>"` and `X-Sentinel-Agent-Id` | `billing-agent` |
| **Display Name** | Human-readable label shown in the Topology Graph and Audit Trail | `Billing MCP Agent` |
| **Principal / SPIFFE ID** | Optional external identity subject (OAuth `sub` or SPIFFE URI). Defaults to `Agent ID`. | `spiffe://prod/ns/agents/sa/billing-agent` |
| **Tier** | Assigns the agent to `AgentGroup::"tier:<tier>"` for tier-level rules | `orchestrator`, `specialist`, `worker`, `external` |
| **Protocol** | Determines how `sentinel-proxy.yaml` routes and parses JSON-RPC bodies | `a2a`, `mcp`, `http`, `grpc` |
| **Identity Mode** | Declares how the agent authenticates at runtime | `sentinel_m2m_key`, `oidc_jwt`, `mtls_spiffe` |
| **Trust Level** | Controls whether `blockUntrustedSideEffects` applies to this agent | `internal`, `partner`, `untrusted` |
| **Exposed Interface / MCP Tool** | Declares an A2A skill or MCP tool name exposed by this agent | `issue_refund`, `tasks_send` |
| **Has External Side Effects** | Marks the interface as mutating/sensitive so untrusted agents are blocked automatically | Checked for `issue_refund`, `deploy_prod` |

### 1-Click Agent M2M Key Issuance
Clicking **`Issue Key`** on any agent row mints a scoped `AuthorizeOnly` Sentinel API Key (`snt_live_...`), displays it in a **show-once amber banner** with a **Copy** button, and links the key's prefix onto the agent card for tracking and rotation.

![Issue Agent M2M Key Banner](/img/console/21-agent-mesh-issue-key.png)

> Pass the copied key in `X-Sentinel-Agent-Key` inside **Antigravity**, **Cline**, **Codex CLI**, or **OpenCode** remote MCP configs, or as `SENTINEL_PROXY_API_KEY` in custom agents.

### 1-Click `sentinel-proxy.yaml` Sidecar Export
Clicking **`Proxy YAML`** on any agent opens an inline dark-themed YAML preview tailored specifically to that agent's protocol (`mcp`, `a2a`, `http`, or `grpc`), identity mode, and your mesh's `requireSignedDelegationChain` guardrail setting — complete with `auto_chain_for_unmodified_agents: true`.

![Auto-Generated sentinel-proxy.yaml Preview](/img/console/22-agent-mesh-proxy-yaml.png)

### Emergency Quarantine (`Quarantine` / `Reactivate`)
- Clicking **`Quarantine`** immediately flips an agent's status to `suspended`.
- Upon publishing, Sentinel emits `mesh-guardrail-suspended-caller` and `mesh-guardrail-suspended-target` Cedar `forbid` rules, cutting off all inbound and outbound traffic for that agent across every PDP in under `50 ms`.
- Clicking **`Reactivate`** restores the agent to `active`.

---

## 3. Fine-Grained Rules & Global Guardrails

The **Rules & Guardrails** tab splits into two side-by-side panels: the **Rule Builder** (left) and **Global Deterministic Guardrails** (right).

![Agent Mesh Rules & Guardrails](/img/console/19-agent-mesh-rules.png)

### Directed Rule Builder (Left Panel)
Create or delete fine-grained inter-agent rules without touching Cedar syntax:
- **Effect**: `PERMIT` or `FORBID`.
- **Source**: Target either a **Specific Agent** (`principal == Agent::"support-orchestrator"`) or an entire **Agent Tier** (`principal in AgentGroup::"tier:orchestrator"`).
- **Target Agent ID & Interfaces**: Pin to a specific agent/tool (e.g., `billing-agent` + `issue_refund`) or use `*` for wildcards.
- **Canonical Action Pills** (multi-select):
  - **A2A Task Actions**: `order_work`, `get_update`, `check_completion`, `cancel_work`
  - **MCP Actions**: `invoke_tool`, `read_resource`, `get_prompt`, `list_capabilities`
- **Runtime Condition Toggles**:
  - **Same Tenant Only**: Enforces `principal.tenant_id == resource.tenant_id`.
  - **Workflow Scoped**: Enforces `context.workflow_id != "" && context.workflow_id == resource.assigned_workflow_id`.
  - **Max Depth Override**: Optional stricter hop cap for sensitive edges (e.g., `Max Depth 1` for billing mutations).
  - **Allowed Origin Roles**: Comma-separated human roles (e.g., `admin, finance_lead`) checked against `context.origin_role` to prevent confused-deputy escalation.
  - **Require HITL Approval**: Enforces `context.hitl_approved == true` (integrates with EE JIT Break-Glass).

### Global Deterministic Guardrails (Right Panel)
Each toggle compiles directly into a top-level Cedar `forbid` policy that **cannot be bypassed by prompt injection or misconfigured `permit` rules**:

| Guardrail Toggle | Compiled Cedar Policy ID | Protection Provided |
| :--- | :--- | :--- |
| **Max Global Delegation Depth** (`0–20`, default `3`) | `mesh-guardrail-max-delegation-depth` | Halts runaway multi-hop fan-out chains (`context.delegation_depth > N`). |
| **Block Self-Invocation & Chain Loops** | `mesh-guardrail-no-self-loops` | Blocks `principal.agent_id == resource.owner_agent_id` and multi-hop cycles in `agent_chain`. |
| **Enforce Cross-Tenant Agent Isolation** | `mesh-guardrail-cross-tenant-isolation` | Unconditionally denies any call where `principal.tenant_id != resource.tenant_id`. |
| **Block Untrusted Agents from Side Effects** | `mesh-guardrail-untrusted-side-effects` | Blocks `trust_level == "untrusted"` agents from invoking any interface with `has_external_side_effects == true`. |
| **Require Signed `X-Sentinel-Delegation`** | `mesh-guardrail-signed-delegation` | Denies multi-hop calls (`delegation_depth > 0`) where `context.delegation_signed == false`. |
| **Default-Deny Unregistered Agents** | `mesh-guardrail-registered-agents-only` | Forbids any calling agent ID not present in the Agent Registry. |

---

## 4. Live Call Simulator ("Test Agent Call")

Before publishing changes to production, test any inter-agent call scenario in the **Call Simulator** tab. The simulator evaluates your **unpublished draft mesh** live through Sentinel's real Cedar `Explain` engine.

![Agent Mesh Call Simulator](/img/console/20-agent-mesh-simulator.png)

### How to Use the Simulator
1. Select **Calling Agent ID**, **Target Agent ID**, **Target Interface / Tool**, and **Action**.
2. Set **Caller Tenant**, **Target Tenant**, **Workflow ID**, **Delegation Depth**, and **Origin Role**.
3. Toggle **HITL Approved** and **Signed Delegation Header** to test guardrail edge cases.
4. Click **`Run Cedar Explain Simulation`** to inspect:
   - The prominent **`ALLOW`** (green) or **`DENY`** (red) decision banner.
   - The exact **Matched Policy IDs** (e.g., `mesh-rule-r-orch-research`, `mesh-guardrail-cross-tenant-isolation`, or `Default Deny`).
   - Full Cedar **Diagnostics** explaining why the decision occurred.

---

## 5. Cedar Preview & Publish

The **Cedar Preview & Publish** tab gives you complete transparency into the exact Cedar code generated from your visual Agent Mesh before it goes live.

![Cedar Preview & Publish](/img/console/23-agent-mesh-cedar-publish.png)

- **Left Code Panel (`Compiled Cedar Schema`)**: Displays the generated `AgentGroup`, `Agent`, `AgentInterface`, and `action` declarations for your application's namespace.
- **Right Code Panel (`Compiled Cedar Policies`)**: Displays every compiled `mesh-guardrail-*` `forbid` rule and `mesh-rule-*` `permit`/`forbid` rule, with a live count (`N Guardrails + M Rules`).
- **Compiler Warnings Banner**: Flags any rules referencing unregistered source/target agents or an empty ruleset before you publish.
- **Change Notes & Publish**:
  - In **Sentinel OSS** (or Enterprise with 4-Eyes disabled): Clicking **`Publish to Sentinel Policy Store`** creates the next immutable Policy Version (`vN`), clears the `Unpublished Draft Changes` badge, and hot-swaps all PDPs in under `50 ms`.
  - In **Sentinel Enterprise** (with **4-Eyes Approval** enabled): Clicking publish automatically creates a **Policy Approval Request** so a peer reviewer can inspect the **4-Eyes Visual Rule Diff** and approve live activation.
