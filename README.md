# Sentinel RBAC v3 — Multi-Tenant Cedar Authorization Platform (.NET 10)

A high-availability, sub-millisecond multi-tenant authorization service built on **.NET 10** and **AWS Cedar** (`MonoCloud.Cedar` native Rust FFI) for Platform-as-a-Service (PaaS) ecosystems consuming shared **Asset Management Services**.

## Key Capabilities

* **Per-Application Isolated Cedar Policies**: Each registered application (`AppId`) submits its own `.cedarschema` and `.cedar` DSL (`RBAC`, `ABAC`, or transitive `Folder`/`Asset` container hierarchies) with zero cross-tenant contention.
* **Sub-Millisecond Runtime & Diagnostic APIs**:
  * `POST /api/v1/apps/{appId}/authorize/can` & `/can-batch` (+ internal gRPC `CheckCan` / `CheckCanBatch`)
  * `POST /api/v1/apps/{appId}/authorize/permissions` — Discovers all permitted actions a principal holds on a resource in a single hydrated pass.
  * `POST /api/v1/apps/{appId}/authorize/explain` — Per-policy permit/forbid override trace, hydrated entity provenance, and `draftPolicies` dry-run testing.
  * `POST /api/v1/playground/evaluate` — Stateless sandbox returning a hierarchical **Cedar AST Decision Tree**.
  * `POST /api/v1/apps/{appId}/policies/generate` — Non-mutating Plain-English-to-Cedar generator (`persisted: false`, compiler-verified via `MonoCloud.Cedar`).
* **API-Managed Immutable Versioning & Instant Rollback**: Monotonic server-allocated versions (`v1..vN`) with O(1) rollback/activation across clustered pods via Redis Pub/Sub (`< 50 ms`).
* **Non-User M2M Principals & Zero-Drift Temporary JIT Roles**: Supports `ServicePrincipal` daemons, cross-app `ExternalApp` M2M callers, and short-lived temporary user roles enforced at wall-clock microsecond precision (`0 ms` stale window).
* **Two Standalone, Independently Deployed React 19 Apps & Docusaurus Portal**:
  * **Internal Platform Administrator Portal** (`apps/admin-portal`) — Internal-facing governance app: app registry, version diffing (`Monaco DiffEditor`), one-click rollback, M2M clients, and temporary JIT roles.
  * **Developer Policy Playground** (`apps/policy-playground`) — Developer-facing sandbox: 3-pane Cedar editor with an interactive `@xyflow/react` Decision Tree + Plain-English-to-Cedar generator.
  * **Docusaurus Documentation Site** (`docs-site/`) — Dedicated **Developer Integration** and **Cloud Administrator** guides.
* **Ultra-Lean Chiseled Containers & Clustered Deployment**:
  * Distroless `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` trimmed single-file containers + `--healthcheck` self-probe.
  * **BYO-Infrastructure Helm Chart** (`deploy/helm/rbac-v3`) with separate internal `adminIngress` and developer `playgroundIngress` + **Clustered Docker Compose** (`deploy/docker-compose/docker-compose.cluster.yml` with Envoy L7 LB + 3-node Apache Kafka KRaft).

## Quick Commands

```bash
# 1. Build & Run .NET 10 Unit + Integration Tests
dotnet test rbac_v3.sln -c Release

# 2. Build Standalone Internal Admin Portal
cd apps/admin-portal && npm install && npm run build

# 3. Build Standalone Developer Policy Playground
cd apps/policy-playground && npm install && npm run build

# 4. Build Docusaurus Documentation Site
cd docs-site && npm install && npm run build

# 5. Lint & Render Helm Chart (BYO Infrastructure Mode)
helm lint deploy/helm/rbac-v3
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete system design specification.
