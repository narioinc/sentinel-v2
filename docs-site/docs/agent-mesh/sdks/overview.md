---
id: overview
title: SDK Integration for Sentinel Agent Mesh
sidebar_label: Overview & Cross-Language API Matrix
---

# SDK Integration for Sentinel Agent Mesh

When building custom multi-agent applications in **Python**, **Node.js (TypeScript)**, **.NET (C#)**, **Java 21**, or **Rust**, Sentinel's official SDKs provide a consistent, cryptographically signed **`DelegationChain`** API alongside **`SentinelClient`** (`check_can` / `can`).

---

## Multi-Hop Delegation Architecture

```mermaid
sequenceDiagram
    participant H as Human (origin_role: support_lead)
    participant A as Orchestrator Agent (Python / TS / .NET)
    participant B as Research Agent (Node.js / Java)
    participant C as Billing MCP Agent (Rust / .NET)
    participant PDP as Sentinel v2 PDP

    H->>A: Request (tenant_acme, wf_900)
    Note over A: DelegationChain.start(scopes=["order_work","get_update","invoke_tool"], max_depth=3)
    A->>B: HTTP / A2A + X-Sentinel-Delegation (depth=1, signed)
    B->>B: DelegationChain.from_headers(headers, secret)
    B->>PDP: CheckCan(Agent::"orchestrator", "order_work", AgentInterface::"research-agent/tasks_send", context)
    PDP-->>B: ALLOW
    Note over B: chain.next_hop("research-agent", attenuate_scopes=["get_update"])
    B->>C: HTTP / MCP + X-Sentinel-Delegation (depth=2, scopes=["get_update"], signed)
    C->>C: Verify signature + CheckCan(context=to_sentinel_context())
```

---

## Cross-Language API Parity Matrix

Every SDK exposes the exact same lifecycle methods, security invariants, and error guarantees using idiomatic types for its language:

| Operation | Python | Node.js / TS | .NET (C#) | Java 21 | Rust |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Core Class / Struct** | `DelegationChain` | `DelegationChain` | `AgentDelegationChain` | `DelegationChain` | `DelegationChain` |
| **Error / Exception** | `DelegationError` | `DelegationError` | `DelegationException` | `DelegationChain.DelegationException` | `DelegationError` |
| **Header Constant** | `DELEGATION_HEADER` | `DELEGATION_HEADER` | `AgentDelegationChain.HeaderName` | `DelegationChain.HEADER_NAME` | `DELEGATION_HEADER` |
| **Start Root Chain** | `DelegationChain.start(...)` | `DelegationChain.start({...})` | `AgentDelegationChain.Start(...)` | `DelegationChain.start(...)` | `DelegationChain::start(...)` |
| **Advance & Attenuate Hop** | `.next_hop(...)` | `.nextHop(...)` | `.NextHop(...)` | `.nextHop(...)` | `.next_hop(...)` |
| **Sign Token** | `.sign(secret)` | `.sign(secret)` | `.Sign(secret)` | `.sign(secret)` | `.sign(secret)` |
| **Export HTTP Headers** | `.to_headers(secret)` | `.toHeaders(secret)` | `.ToHeaders(secret)` | `.toHeaders(secret)` | `.to_headers(secret)` |
| **Verify Raw Token** | `DelegationChain.verify(...)` | `DelegationChain.verify(...)` | `AgentDelegationChain.Verify(...)` | `DelegationChain.verify(...)` | `DelegationChain::verify(...)` |
| **Verify From Headers** | `DelegationChain.from_headers(...)` | `DelegationChain.fromHeaders(...)` | `AgentDelegationChain.FromHeaders(...)` | `DelegationChain.fromHeaders(...)` | `DelegationChain::from_headers(...)` |
| **Build Cedar Context** | `.to_sentinel_context(...)` | `.toSentinelContext(...)` | `.ToSentinelContext(...)` | `.toSentinelContext(...)` | `.to_sentinel_context(...)` |

---

## Cross-Language Wire Format (`X-Sentinel-Delegation`)

All 5 SDKs and **`sentinel-proxy`** share the **exact same wire format**, so a Python orchestrator can seamlessly call a Node.js specialist agent, which calls a Rust MCP server or .NET billing service:

```text
X-Sentinel-Delegation: <base64url(payload_json)>.<base64url(hmac_sha256(secret, payload_b64))>
```

| Field | Type | Enforced Invariant |
| :--- | :--- | :--- |
| `root_principal` | `string` | Originating human or system trigger (e.g., `User::alice`) |
| `origin_role` | `string` | Originating human's role checked against `AllowedOriginRoles` in Cedar |
| `tenant_id` | `string` | Tenant boundary enforced by `mesh-guardrail-cross-tenant-isolation` |
| `workflow_id` | `string` | Active workflow/session ID checked by workflow-scoped rules |
| `delegation_depth` | `int` | Current hop count (starts at `0`, incremented by `1` per hop) |
| `max_depth` | `int` | Maximum allowed hops across the chain |
| `agent_chain` | `string[]` | Ordered list of agents traversed (prevents invocation cycles) |
| `allowed_scopes` | `string[]` | Strictly attenuated set of permitted actions (set intersection on every hop) |
| `hitl_approved` | `bool` | Whether a human approved high-risk elevation for this chain |
| `expires_at_unix` | `int64` | Unix timestamp after which the delegation token is rejected fail-closed |

---

## Language Guides (Full API Reference + Line-by-Line Walkthroughs)

- [**Python (`sentinel-authz`)**](./python) — `DelegationChain`, `DelegationError`, `SentinelClient` + FastAPI & `httpx` walkthrough
- [**Node.js / TypeScript (`@sentinel/authz-sdk`)**](./nodejs) — `DelegationChain`, `DelegationChainPayload`, `StartDelegationOptions` + Express MCP walkthrough
- [**.NET / C# (`Sentinel.Authz.Sdk`)**](./dotnet) — `AgentDelegationChain`, `DelegationException`, `SentinelClient` + ASP.NET Core walkthrough
- [**Java 21 (`io.sentinel.authz`)**](./java) — `DelegationChain`, `DelegationChain.Payload`, `DelegationException` + `HttpClient` walkthrough
- [**Rust (`sentinel-authz-sdk`)**](./rust) — `DelegationChain`, `DelegationError`, `SentinelClient` + Axum & Reqwest walkthrough
