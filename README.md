<p align="center">
  <img src="./assets/branding/sentinel-poster.jpg" alt="Sentinel — Multi-Tenant Cedar Authorization Platform" width="100%" />
</p>

# Sentinel Access Control (v2) & Sentinel Agent Mesh — Open-Source Fine-Grained Authorization Platform

[![CI Build & Tests](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Docs Deploy](https://github.com/narioinc/sentinel-v2/actions/workflows/deploy-docs.yml/badge.svg)](https://narioinc.github.io/sentinel-v2/)
[![OSS Edition Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=OSS%20Tests)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Enterprise Edition Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=EE%20Tests)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Agent Mesh Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Agent%20Mesh%20(MCP%2FA2A))](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Admin Portal Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Admin%20Portal%20UI)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![sentinel-proxy Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=sentinel-proxy&logo=rust)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
<br />
[![Architectures](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-059669?logo=arm)](https://hub.docker.com/u/narioinc89)
[![Docker Builds](https://img.shields.io/badge/docker%20builds-OSS%20Only-059669?logo=docker)](https://hub.docker.com/u/narioinc89)
[![Enterprise License](https://img.shields.io/badge/ee%2F%20license-BSL%201.1%20%E2%86%92%20GPLv2%20(4y)-4f46e5)](./ee/LICENSE-ENTERPRISE.txt)
<br />
[![authz-api (OSS)](https://img.shields.io/docker/v/narioinc89/authz-api?sort=semver&label=authz-api%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/authz-api)
[![authz-worker (OSS)](https://img.shields.io/docker/v/narioinc89/authz-worker?sort=semver&label=authz-worker%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/authz-worker)
[![sentinel-proxy (OSS)](https://img.shields.io/docker/v/narioinc89/sentinel-proxy?sort=semver&label=sentinel-proxy%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/sentinel-proxy)
[![admin-portal (OSS)](https://img.shields.io/docker/v/narioinc89/admin-portal?sort=semver&label=admin-portal%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/admin-portal)
[![policy-playground (OSS)](https://img.shields.io/docker/v/narioinc89/policy-playground?sort=semver&label=policy-playground%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/policy-playground)
[![service-admin-portal (OSS)](https://img.shields.io/docker/v/narioinc89/service-admin-portal?sort=semver&label=service-admin-portal%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/service-admin-portal)
[![docs-site (OSS)](https://img.shields.io/docker/v/narioinc89/docs-site?sort=semver&label=docs-site%20(OSS)&logo=docker&color=2496ED)](https://hub.docker.com/r/narioinc89/docs-site)
<br />
[![.NET SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=.NET%20SDK%20Tests&logo=dotnet)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Node.js SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Node.js%20SDK%20Tests&logo=nodedotjs)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![GraphQL SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=GraphQL%20SDK%20Tests&logo=graphql)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Python SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Python%20SDK%20Tests&logo=python)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Java 21 SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Java%2021%20SDK%20Tests&logo=openjdk)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)
[![Rust SDK Tests](https://img.shields.io/github/actions/workflow/status/narioinc/sentinel-v2/ci.yml?branch=main&label=Rust%20SDK%20Tests&logo=rust)](https://github.com/narioinc/sentinel-v2/actions/workflows/ci.yml)

> **Live Documentation**: https://narioinc.github.io/sentinel-v2/  
> **Sentinel Agent Mesh Docs**: https://narioinc.github.io/sentinel-v2/agent-mesh/overview

**Sentinel** is an open-source, multi-tenant **Fine-Grained Authorization (FGA)** platform powered by **AWS Cedar** and **.NET 10** — offering **two core services** on one unified policy engine:

| Service | What It Protects | Key Features |
| :--- | :--- | :--- |
| **1. Sentinel Access Control** | **Apps, Microservices, APIs & GraphQL** | Sub-ms RBAC/ABAC/ReBAC over HTTP & gRPC, 5 official SDKs, zero-code Rust sidecar proxy (`sentinel-proxy`), Policy Playground, Visual Schema/Policy views, 2FA, OIDC/SAML SSO, and Enterprise Governance. |
| **2. Sentinel Agent Mesh** | **AI Agents & Multi-Agent Systems (A2A & MCP)** | Zero-trust inter-agent call boundaries (`order_work`, `get_update`, `invoke_tool`), deterministic Cedar `forbid` guardrails (anti-loop, max delegation depth, cross-tenant isolation, HITL gates, 1-click Quarantine), native **MCP & A2A** parsing in `sentinel-proxy`, signed **`DelegationChain`** helpers across all 5 SDKs, dedicated **Agent Mesh** Admin UI, and zero-code integration for **Antigravity, Cline, OpenAI Codex CLI, OpenCode & Cursor**. |

## Key Capabilities

* **Sentinel Agent Mesh (AI Agent-to-Agent & MCP Authorization)**:
  * Dedicated **Agent Mesh** Control Plane API (`/api/v1/apps/{appId}/agent-mesh/...`) & Admin Console UI (Topology Graph, Agent & Identity Enrollment, Rules & Guardrails, Call Simulator, Cedar Preview & Publish, 1-Click Agent M2M Key issuance, Quarantine/Suspend, and `sentinel-proxy.yaml` export).
  * Deterministic Cedar compiler with 6 built-in non-LLM-bypassable `forbid` guardrails (max delegation depth, self-loop & cycle blocking, cross-tenant isolation, untrusted side-effects blocking, signed delegation enforcement, default-deny unregistered agents).
  * Native **MCP** (`tools/call`, `resources/read`, `prompts/get`) and **A2A** (`tasks/send`, `tasks/get`, `tasks/cancel`) JSON-RPC inspection + proxy-managed delegation chaining in **`sentinel-proxy`** (enabling zero-code protection for **Antigravity, Cline, Codex CLI, OpenCode & Cursor**), paired with HMAC-SHA256 **`DelegationChain`** attenuation helpers across all 5 SDKs.

* **Per-Application & N:1 Multi-Tenant Cedar Policies**: Each registered application (`AppId`) owns a Cedar namespace and supports both single-policy (`default`) and **N:1 Named Policy Profiles** assigned across sub-tenants (`AppTenant`), with **fail-closed denial** for unregistered/suspended tenants and **app-level (`_app`) shared roles & entities**.
* **Multi-Organization Identity, 2FA, Sentinel Access Policies & Federated OIDC SSO**:
  * Clean self-service **Sign In / 2-Step Register** flow with silent organization creation and strict `org_id` isolation across **all HTTP and gRPC APIs** (apps, users, access policies, OIDC providers, and audit logs).
  * Unified **`Admin`** and **`Developer`** roles with Admin-managed **Sentinel Access Policies** (fail-closed Resource × Action authorization on Sentinel entities), optional **TOTP 2FA** (QR code + manual key + 8 recovery codes), and **Federated OIDC SSO** (Okta, Microsoft Entra ID / Azure B2C, AWS Cognito).
* **5 Language SDKs with 1:1 HTTP ↔ gRPC Parity (44 Operations)**:
  * Official SDKs & runnable `/sample` apps for **.NET (`Sentinel.Authz.Sdk`)**, **Java 21**, **Node.js/TypeScript**, **Python 3.11+**, and **Rust**, backed by scoped **App API Keys**, **BYOK**, and pluggable `ISecretStorageProvider` / `ISentinelCallAuthenticator` / `ISentinelCallAuthorizer` hooks.
* **Optional Rust Sidecar Proxy (`proxy/sentinel-proxy`)**:
  * Language-agnostic, zero-code-change inline **Policy Enforcement Point (PEP)** that intercepts incoming HTTP requests before they reach your application and only forwards traffic when Sentinel allows it.
  * 100% YAML-driven extraction across **12 data sources** (`literal`, `env`, `path_param`, `query`, `header`, `cookie`, JWKS-verified `jwt_claim`, `body_json` JSONPath/JSON Pointer, `body_form`, `method_map`, `request_meta`, `template`) and **8 chainable transforms**, supporting gRPC (`AuthzDataPlane.CheckCan` & `CheckCanBatch`) and HTTP PDP transports, zero-copy streaming for non-body routes, `shadow` mode rollouts, Prometheus `/metrics`, W3C `traceparent` propagation, and Kubernetes Native Sidecar deployment (`narioinc89/sentinel-proxy`).
  * Security-hardened out of the box (path traversal/encoding rejection, asymmetric JWT allowlist, HTTPS-only JWKS, automatic `inject_headers` anti-spoofing, RFC 9110 `Connection` stripping, and built-in `validate` / `test` / `schema` CLI).
* **Sub-Millisecond Runtime, Diagnostic & Discovery APIs**:
  * `POST /api/v1/apps/{appId}/authorize/can` & `/can-batch` (+ gRPC `AuthzDataPlane` / `InternalAuthz`)
  * `POST /api/v1/apps/{appId}/authorize/permissions` — Discovers all permitted actions a principal holds on a resource in a single hydrated pass.
  * `POST /api/v1/apps/{appId}/authorize/explain` — Per-policy permit/forbid override trace, hydrated entity provenance, and `draftPolicies`/`draftSchema` dry-run testing.
  * `POST /api/v1/playground/evaluate` & `POST /api/v1/playground/generate` — Authenticated sandbox returning a hierarchical **Cedar AST Decision Tree** and compiler-verified **Plain-English to Cedar Schema + Policies**.
  * `GET /api/v1/org/audit-trail` (Org-Scoped) · `GET /api/v1/admin/audit-trail`, `GET /api/v1/admin/health/components`, & `GET /api/v1/admin/telemetry/otel` (Service Operator Only).
  * **Opt-In OpenTelemetry + Jaeger Tracing**: Zero-cost when disabled; when enabled via `OpenTelemetry__Enabled=true`, exports OTLP traces under distinct service names (`sentinel-control-api`, `sentinel-pdp-api`, `sentinel-worker`) with bottleneck spans across Cedar PDP/Compiler, PIP Hydrator, L1/L2 Cache, Policy Lifecycle, AI Authoring, Background Workers, and Kafka.
  * **Built-in API Docs**: Interactive REST **Swagger UI** (`/swagger`, `/openapi/v1.json`), **gRPC Server Reflection** (`:8081`), and browser **gRPC Reference** (`/grpc-docs`, `/grpc-docs/authz.proto`).
* **API-Managed Immutable Versioning & Instant Rollback**: Monotonic server-allocated versions (`v1..vN`) with O(1) rollback/activation across clustered pods via Redis Pub/Sub (`< 50 ms`).
* **Non-User M2M Principals & Zero-Drift Temporary JIT Roles**: Supports `ServicePrincipal` daemons, cross-app `ExternalApp` M2M callers, and short-lived temporary user roles enforced at wall-clock microsecond precision (`0 ms` stale window).
* **Three Standalone React 19 Portals & Docusaurus Docs Site**:
  * **Organization Admin Portal** (`apps/admin-portal`) — End-user org governance: self-service login/register, 2FA, org users, Sentinel Access Policies, Federated OIDC SSO, apps, policy version diffing (`Monaco DiffEditor`), rollback, M2M/JIT roles, and org-scoped Audit Trail.
  * **Developer Policy Playground** (`apps/policy-playground`) — Authenticated developer sandbox: 3-pane Cedar editor with an interactive `@xyflow/react` Decision Tree + Plain-English-to-Cedar generator.
  * **Sentinel Service Admin Portal** (`apps/service-admin-portal`) — Operator-only portal (`X-Platform-Admin-Key`) for **Service Health**, **Global Audit Trail**, and **OpenTelemetry / Jaeger** multi-service trace diagnostics.
  * **Docusaurus Documentation Site** (`docs-site/`) — Dedicated **Developer Integration**, **SDKs**, **Sidecar Proxy**, and **Cloud Administrator** guides.
* **Ultra-Lean Chiseled Containers & Clustered Deployment**:
  * Distroless `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` trimmed single-file containers + `--healthcheck` self-probe.
  * **Multi-Architecture Distroless Containers (`linux/amd64` + `linux/arm64`)**: All 7 Docker Hub images (`narioinc89/*`) are published as unified multi-arch manifests, running natively on **AWS Graviton (ARM64)**, Ampere, and x86_64 nodes with zero Helm chart changes.
  * **BYO-Infrastructure Helm Chart** (`deploy/helm/sentinel`) with separate `adminIngress`, `playgroundIngress`, and internal `serviceAdminIngress` + **Clustered Docker Compose** (`deploy/docker-compose/docker-compose.cluster.yml` with Envoy L7 LB, optional Jaeger `otel` profile, and 3-node Apache Kafka KRaft).

## Deploy to Kubernetes with Helm (Published Docker Hub Images)

Pre-built, hardened distroless images are published on Docker Hub under **`narioinc89`** (`narioinc89/authz-api:2.4.0`, `narioinc89/authz-worker:2.4.0`, `narioinc89/admin-portal:2.4.0`, `narioinc89/policy-playground:2.4.0`, `narioinc89/service-admin-portal:2.4.0`, `narioinc89/docs-site:latest`, and optional sidecar `narioinc89/sentinel-proxy:2.5.0`).

### Option 1: Quickstart / Dev Cluster (Self-Contained Postgres + Redis)

Save this sample `values-dev.yaml`:

```yaml
image:
  repositoryPrefix: "narioinc89"
  tag: "1.0.0"

postgresql:
  enabled: true
redis:
  enabled: true
externalRedis:
  enabled: false
kafka:
  enabled: false
externalKafka:
  enabled: false
aiAuthoring:
  enabled: false

auth:
  enableDevHeaders: true # Auto-generates a random 32-char admin key in a K8s Secret

pdpApi:
  replicaCount: 2
  autoscaling: { enabled: false }
  pdb: { enabled: false }
controlApi:
  replicaCount: 1
worker:
  replicaCount: 1

adminUi:
  enabled: true
  replicaCount: 1
  serviceType: NodePort
  nodePort: 30080
playgroundUi:
  enabled: true
  replicaCount: 1
  serviceType: NodePort
  nodePort: 30081
serviceAdminUi:
  enabled: true
  replicaCount: 1

# Optional: Enable OpenTelemetry + Jaeger tracing
openTelemetry:
  enabled: false
  otlpEndpoint: "http://jaeger-otlp:4317"
  jaegerQueryUrl: "http://jaeger-query:16686"
```

Deploy with Helm:

```bash
git clone https://github.com/narioinc/sentinel-v2.git
cd sentinel-v2

helm upgrade --install sentinel ./deploy/helm/sentinel \
  --namespace sentinel --create-namespace \
  -f values-dev.yaml \
  --wait
```

Port-forward (or access via NodePort `30080` / `30081`):

```bash
kubectl -n sentinel port-forward svc/sentinel-admin-ui-svc 8090:8080
kubectl -n sentinel port-forward svc/sentinel-playground-ui-svc 8091:8080
kubectl -n sentinel port-forward svc/sentinel-service-admin-ui-svc 8092:8080
```

* **Organization Admin Portal**: `http://localhost:8090` (Swagger UI at `/swagger`; when `seedDemoData: true`, demo org account is `sentinelmock@example.com` / `password`, or click **Register** to create a clean isolated org)
* **Policy Playground**: `http://localhost:8091` (gRPC Docs at `/grpc-docs`)
* **Service Admin Portal (Operators)**: `http://localhost:8092` (authenticate with `X-Platform-Admin-Key` from K8s Secret)

### Option 2: Production Cluster (Bring-Your-Own Postgres, Redis, Kafka & OIDC)

Create `values-prod.yaml` referencing your pre-existing Kubernetes Secrets:

```yaml
image:
  repositoryPrefix: "narioinc89"
  tag: "1.0.0"

auth:
  enableDevHeaders: false
  authority: "https://idp.corp.example.com"
  audience: "sentinel-v2"

externalPostgresql:
  existingSecret: "corp-rds-sentinel-secret"
  readWriteConnectionKey: "connection-string-rw"
  readOnlyConnectionKey: "connection-string-ro"

externalRedis:
  enabled: true
  existingSecret: "corp-redis-sentinel-secret"
  connectionStringKey: "redis-connection"

externalKafka:
  enabled: true
  bootstrapServers: "kafka-bootstrap.messaging.svc.cluster.local:9092"
  topicAssetEvents: "platform.entities.lifecycle.v1"
  existingSecret: "corp-kafka-sasl-secret"

adminIngress:
  enabled: true
  className: "internal-nginx"
  host: "admin.sentinel.internal"
playgroundIngress:
  enabled: true
  className: "external-nginx"
  host: "playground.sentinel.dev.example.com"
```

```bash
helm upgrade --install sentinel ./deploy/helm/sentinel \
  --namespace platform-authz --create-namespace \
  -f values-prod.yaml
```

## Quick Commands

```bash
# 1. Build & Run .NET 10 Unit + Integration Tests
dotnet test rbac_v3.sln -c Release

# 2. Build Standalone Internal Admin Portal
cd apps/admin-portal && npm install && npm run build

# 3. Build Standalone Developer Policy Playground
cd apps/policy-playground && npm install && npm run build

# 4. Build Standalone Sentinel Service Admin Portal (Health, Global Audit & OpenTelemetry)
cd apps/service-admin-portal && npm install && npm run build

# 5. Build & Test Optional Rust Sidecar Proxy (sentinel-proxy)
cd proxy/sentinel-proxy && cargo test && cargo run -- validate -c examples/sentinel-proxy.yaml

# 6. Build Docusaurus Documentation Site
cd docs-site && npm install && npm run build

# 7. Lint & Render Helm Chart (BYO Infrastructure Mode)
helm lint deploy/helm/sentinel
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete system design specification.
