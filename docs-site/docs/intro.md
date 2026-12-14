---
id: intro
slug: /
title: Sentinel Access Control (v2)
---

# Sentinel Access Control (v2)

![Sentinel — Multi-Tenant Cedar Authorization Platform](/img/sentinel-poster.jpg)

**Sentinel** is an open-source, multi-tenant **Fine-Grained Authorization (FGA)** platform powered by **AWS Cedar**. It provides **two core services** built on one unified Cedar policy engine:

---

## Explore Our Two Main Services

| Service | What It Protects | Start Exploring |
| :--- | :--- | :--- |
| **1. Sentinel Access Control** | **Applications, Microservices, APIs & GraphQL** — Multi-tenant RBAC, ABAC, ReBAC, hierarchies, SDKs, `sentinel-proxy`, Admin Console & Enterprise Governance. | [Developer Quickstart](/developers/quickstart) · [SDKs](/sdks/overview) · [Sidecar Proxy](/proxy/overview) · [Console Guide](/console/overview-and-onboarding) · [Cloud Admin](/administrators/architecture-and-clustering) |
| **2. Sentinel Agent Mesh** | **AI Agents & Multi-Agent Systems (A2A & MCP)** — Zero-trust inter-agent call boundaries, anti-loop & delegation-depth guardrails, signed delegation chains across all 5 SDKs, and zero-code integration for **Antigravity, Cline, Codex & OpenCode**. | [Agent Mesh Overview](/agent-mesh/overview) · [Quickstart & Enrollment](/agent-mesh/quickstart-and-enrollment) · [Existing Agents](/agent-mesh/integrating-existing-agents) · [MCP & A2A Proxy](/agent-mesh/proxy-mcp-and-a2a) · [Agent Mesh UI](/agent-mesh/console-agent-mesh) |

---

## Why Enterprises Choose Sentinel

- **One Engine for Every Access Model** — Model roles (RBAC), attributes (ABAC), relationships/hierarchies (ReBAC), separation of duties, and explicit `forbid` guardrails in human-readable Cedar policies.
- **Built-In Governance & Safe Rollouts** — Test candidate policies against real historical traffic (**What-If Replay**), enforce optional **4-Eyes Policy Approvals**, and roll back across your entire cluster in under `50 ms`.
- **Compliance-Ready Auditability** — Every policy change, role grant, and allow/deny decision is recorded in a **tamper-evident SHA-256 hash chain** with one-click **NDJSON / CSV SIEM export**.
- **Enterprise Identity Ready** — Built-in **OIDC SSO** (Okta, Microsoft Entra ID, Cognito), **TOTP 2FA**, **SCIM 2.0** user/group sync, and strict **multi-organization & multi-tenant isolation**.
- **Zero Vendor Lock-In & Multi-Arch Ready** — Runs in your own Kubernetes cluster or Docker environment using your existing PostgreSQL, Redis, and Kafka infrastructure, with distroless non-root images built natively for both **`linux/amd64`** and **`linux/arm64` (AWS Graviton / Ampere)**.

---

## Why Developers Love Sentinel

- **Eliminate Permission Spaghetti** — Replace brittle `if (user.role === ...)` checks across microservices with a single sub-millisecond `/can`, `/can-batch`, or `/permissions` call over **HTTP or gRPC**.
- **Zero-Code Adoption Option** — Drop in the optional **Rust Sidecar Proxy (`sentinel-proxy`)** in front of legacy or polyglot APIs to enforce policies via YAML without changing a single line of application code.
- **5 Official SDKs** — First-class, idiomatic clients with runnable samples for **.NET**, **Java**, **Node.js / TypeScript**, **Python**, and **Rust**.
- **Visual Policy Authoring & Debugging** — Draft policies from plain English, inspect exact **AST decision trees** in the interactive **Policy Playground**, and trace why any request was allowed or denied via `/explain`.
- **Built for Modern Architectures** — Supports machine-to-machine (**M2M**) service principals, **just-in-time (JIT) expiring roles** with zero stale window, and opt-in **OpenTelemetry + Jaeger** tracing.

---

## Editions & Licensing (OSS vs. Enterprise)

Sentinel follows an **Open Core** model with a clean compile-time split (`-p:SentinelEdition=oss` vs `-p:SentinelEdition=ee`):

- **Sentinel Open Source (OSS)** — All code outside `ee/`, **all 6 SDKs**, the **Rust Sidecar Proxy**, **Admin Console & Policy Playground** (including Visual Schema Graph, Policy Cards, Access Matrix & Rule-Match Overlay), and **all public Docker Hub images (`narioinc89/*`)**. Public Docker images are always built purely from Sentinel OSS with zero `ee/` components.
- **Sentinel Enterprise (`ee/`)** — Licensed under **Business Source License 1.1 (BSL 1.1)** with a maximum **4-year vesting period**, after which each release automatically converts to **GNU General Public License v2.0 (GPL-2.0)** (see `ee/LICENSE-ENTERPRISE.txt`).

| Capability | Sentinel OSS | Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2) |
| --- | :---: | :---: |
| Core Cedar PDP (`HTTP` & `gRPC`), Hot-Swap Cache, Multi-Tenant Policies | Included | Included |
| All 6 SDKs (.NET, HotChocolate, Node/GraphQL, Java, Python, Rust) & `sentinel-proxy` | Included | Included |
| Admin Console, Policy Playground, Visual Schema Graph, Policy Cards, Access Matrix & Rule-Match Overlay | Included | Included |
| Local Auth, TOTP 2FA, OIDC SSO, App API Keys, M2M & Expiring JIT Roles | Included | Included |
| Core Decision & Policy Audit Trail API | Included | Included |
| **Sentinel Agent Mesh** (Control Plane, Cedar Compiler, Admin UI, MCP/A2A Proxy & 5-SDK Delegation Chains) | Included | Included |
| **Federated SAML 2.0 SSO** (Okta, Entra ID, Keycloak, ADFS, Ping) | — | **Enterprise** |
| **4-Eyes Policy Approval Workflow & 4-Eyes Visual Rule Diff** | — | **Enterprise** |
| **What-If Historical Audit Replay** | — | **Enterprise** |
| **Tamper-Evident SHA-256 Audit Hash Chain & SIEM Export (NDJSON/CSV)** | — | **Enterprise** |
| **SCIM 2.0 Automated User & Group Provisioning** | — | **Enterprise** |
| **Access Reviews & Recertification Campaigns (CSV Evidence)** | — | **Enterprise** |
| **Policy Guardrails & Pre-Activation Cedar Test Suites** | — | **Enterprise** |
| **Real-Time SIEM & Webhook Streaming (HMAC-SHA256)** | — | **Enterprise** |
| **Blast-Radius & 90-Day Least-Privilege Analytics** | — | **Enterprise** |
| **GitOps Signed Policy Bundles & `Dev → Staging → Prod` Promotion Pipelines** | — | **Enterprise** |
| **Self-Service JIT Break-Glass Elevation Workflows (4-Eyes)** | — | **Enterprise** |

Query `GET /api/v1/system/capabilities` on any running instance to inspect its active `edition`, `licenseStatus`, and enabled `features`.

---

## How Sentinel Fits Into Your Stack

```mermaid
flowchart LR
    Apps["Your Apps & Microservices\n(SDKs or Rust Sidecar Proxy)"] -->|"Sub-ms Allow / Deny\n(HTTP or gRPC)"| PDP["Sentinel PDP\n(AWS Cedar Engine)"]
    Devs["Developers & Architects"] -->|"Author & Test Policies\n(Policy Playground)"| Control["Sentinel Control Plane"]
    Admins["Security & Cloud Admins"] -->|"Approvals, Audit Trail,\nSSO & Rollbacks"| Control
    Control -->|"Hot-Swap < 50 ms\n(Redis Pub/Sub)"| PDP
```

---

## Where to Start

| Audience | Recommended Starting Point |
| --- | --- |
| **Application Developers** | [Onboarding & Quickstart](./developers/quickstart) · [Cedar Modeling Guide](./developers/modeling-cedar-dsl) · [SDKs](./sdks/overview) |
| **Zero-Code API Protection** | [Sidecar Proxy Overview](./proxy/overview) · [Docker Compose Quickstart](./proxy/getting-started-docker-compose) |
| **Architects & Policy Authors** | [Industry Policy Blueprints](./examples/overview) · [4-Level Hierarchical Org Example](./examples/hierarchical-org-example) |
| **Portal & Console Users** | [Admin & Developer Console Guide](./console/overview-and-onboarding) |
| **Platform & Cloud Admins** | [Clustered Architecture](./administrators/architecture-and-clustering) · [Scaling & Capacity Sizing](./administrators/scaling-and-sizing) · [Kubernetes Helm (BYOI)](./administrators/kubernetes-helm-byoi) |
