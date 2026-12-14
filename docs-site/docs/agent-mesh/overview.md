---
id: overview
title: Sentinel Agent Mesh Overview
sidebar_label: Overview & Threat Model
---

# Sentinel Agent Mesh

**Sentinel Agent Mesh** is Sentinel v2's zero-trust authorization control plane for **multi-agent AI systems** communicating over **A2A (Agent-to-Agent)**, **MCP (Model Context Protocol)**, **HTTP**, and **gRPC**.

As AI agents increasingly invoke each other to delegate work (`order_work`), poll status (`get_update`, `check_completion`), invoke tools (`invoke_tool`), and read shared context (`read_resource`), static service-account RBAC collapses. Agents are non-deterministic, vulnerable to prompt injection, and operate across multi-hop delegation chains.

Sentinel Agent Mesh enforces **deterministic, non-LLM-bypassable Cedar boundaries** *outside* the model — compiling your visual agent topology, inter-agent rules, and global safety guardrails directly into standard Sentinel Cedar policies.

---

## Architecture at a Glance

```mermaid
flowchart LR
    Human["Human / Trigger"] -->|"JWT / Session"| Orch["Orchestrator Agent\n(Antigravity / Cline / Codex / Custom)"]
    Orch -->|"A2A / MCP + X-Sentinel-Delegation"| Proxy1["sentinel-proxy\n(MCP/A2A Gateway)"]
    Proxy1 -->|"CheckCan + Delegation Context"| PDP["Sentinel v2 PDP\n(Compiled Cedar Engine)"]
    PDP -->|"ALLOW / DENY + Audit"| Proxy1
    Proxy1 -->|"Forward if ALLOW"| Spec["Specialist Agent\n(e.g. Research / Billing)"]
    Spec -->|"Attenuated Hop (depth + 1)"| Proxy2["sentinel-proxy\n(Sidecar)"]
    Proxy2 -->|"CheckCan"| PDP
    Proxy2 -->|"Forward if ALLOW"| Worker["Worker Agent / MCP Tool"]

    Admin["Admin Console\n(Agent Mesh UI)"] -->|"Agents, Rules, Guardrails"| MeshAPI["Agent Mesh Control Plane"]
    MeshAPI -->|"Compile & Publish"| Store["Sentinel Policy Store"]
    Store -->|"Hot-Swap < 50 ms"| PDP
```

---

## Multi-Agent Threat Model & Sentinel Defenses

| Threat | What Goes Wrong Without Boundaries | How Sentinel Agent Mesh Stops It |
| :--- | :--- | :--- |
| **Prompt Injection Lateral Movement** | A malicious document or ticket tricks an agent into invoking a peer agent's `issue_refund`, `deploy_prod`, or `export_all` interface. | Cedar `forbid` guardrails execute **outside the LLM**. Even a completely jailbroken agent cannot invoke an unpermitted interface or bypass HITL gates. |
| **Confused Deputy Escalation** | Agent A (acting for a junior analyst) asks Agent B (which holds broad finance rights) to execute a privileged operation. | Signed `X-Sentinel-Delegation` headers carry `origin_role`, `root_principal`, and `allowed_scopes` across hops. Cedar evaluates the **intersection** of caller and origin permissions. |
| **Infinite Agent Loops & Fan-Out Storms** | Agent A calls Agent B, which calls Agent A (or chains 15 hops deep), burning compute and cascading mutations. | Global Cedar guardrails enforce `maxGlobalDelegationDepth` (default `3`) and `blockSelfInvocationLoops`, plus cycle detection on `agent_chain`. |
| **Cross-Tenant Data Leakage** | A shared multi-tenant orchestrator accidentally passes Tenant A's context to a specialist agent operating on Tenant B's resources. | Built-in `mesh-guardrail-cross-tenant-isolation` (`principal.tenant_id != resource.tenant_id`) denies cross-tenant calls unconditionally. |
| **Compromised / Rogue Agent** | An external or partner agent begins probing internal tools or exhibiting anomalous behavior. | **1-Click Quarantine (`suspended`)** immediately emits `forbid` rules blocking all inbound and outbound calls for that agent across the mesh. |

---

## Core Design Principle: Compiled Cedar, Single Source of Truth

Sentinel Agent Mesh does **not** run a separate policy engine. Every Agent Mesh definition compiles deterministically into:
1. A strongly typed **Cedar Schema** (`AgentGroup`, `Agent`, `AgentInterface`, and 8 canonical agent actions: `order_work`, `get_update`, `check_completion`, `cancel_work`, `invoke_tool`, `read_resource`, `get_prompt`, `list_capabilities`).
2. An annotated **Cedar Policy Set** (`mesh-guardrail-*` `forbid` rules + `mesh-rule-*` `permit`/`forbid` edges).

Because the compiled output is standard Sentinel Cedar, you automatically inherit:
- Sub-millisecond PDP evaluation & L1/L2 caching
- Interactive `Explain` call simulation & Policy Playground debugging
- Immutable Policy Versioning & `< 50 ms` rollback
- OpenTelemetry distributed tracing across agent hops

---

## Licensing: Open Core (OSS vs. Enterprise)

Sentinel Agent Mesh follows Sentinel's **Hybrid Open Core** model:

| Capability | Sentinel OSS | Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2) |
| :--- | :---: | :---: |
| Agent Mesh Control Plane APIs (`/api/v1/apps/{appId}/agent-mesh/...`) | Included | Included |
| Deterministic Cedar Compiler & Drift Detection | Included | Included |
| Admin Console **Agent Mesh** Page (Topology, Registry, Rules, Call Simulator, Publish) | Included | Included |
| 1-Click Agent M2M Key Issuance, Quarantine/Suspend & `sentinel-proxy.yaml` Export | Included | Included |
| `sentinel-proxy` Native **MCP** & **A2A** Parsing + Proxy-Managed Delegation Chaining | Included | Included |
| `DelegationChain` Attenuation Helper across all 5 SDKs (Python, Node.js, .NET, Java, Rust) | Included | Included |
| **4-Eyes Approval Workflow** on Agent Mesh Policy Publishes | — | **Enterprise** |
| **HITL / Self-Service JIT Break-Glass** Elevation for High-Risk Agent Calls | — | **Enterprise** |
| **Policy Guardrails & Pre-Activation Test Suites** for Agent Mesh Changes | — | **Enterprise** |
| **Real-Time SIEM / Webhook Alerts** on Denied Inter-Agent Lateral Movement | — | **Enterprise** |
| **Blast-Radius & 90-Day Least-Privilege Analytics** across Registered Agents | — | **Enterprise** |

---

## Next Steps

- [Quickstart & Identity Enrollment](./quickstart-and-enrollment) — Register your first agents, issue M2M keys or bind OAuth/SPIFFE identities, and publish your mesh.
- [Integrating Existing Agents (Antigravity, Cline, Codex, OpenCode)](./integrating-existing-agents) — Drop-in zero-code MCP/A2A configs for off-the-shelf coding & autonomous agents.
- [MCP & A2A Sidecar Proxy Guide](./proxy-mcp-and-a2a) — Configure `sentinel-proxy` for JSON-RPC enforcement and automatic delegation chaining.
- [SDK Integration (Python, Node.js, .NET, Java, Rust)](./sdks/overview) — Propagate signed, attenuated delegation headers across custom multi-agent services.
