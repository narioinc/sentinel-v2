<p align="center">
  <img src="./assets/branding/sentinel-poster.jpg" alt="Sentinel — Multi-Tenant Cedar Authorization Platform" width="100%" />
</p>

# Sentinel — Multi-Tenant Cedar Authorization Platform (.NET 10)

> **Live Documentation**: https://narioinc.github.io/sentinel-v2/

A high-availability, sub-millisecond multi-tenant authorization service built on **.NET 10** and **AWS Cedar** (`MonoCloud.Cedar` native Rust FFI) for external applications and Platform-as-a-Service (PaaS) ecosystems.

## Key Capabilities

* **Per-Application & N:1 Multi-Tenant Cedar Policies**: Each registered application (`AppId`) owns a Cedar namespace and supports both single-policy (`default`) and **N:1 Named Policy Profiles** assigned across sub-tenants (`AppTenant`), with **fail-closed denial** for unregistered/suspended tenants and **app-level (`_app`) shared roles & entities**.
* **Sub-Millisecond Runtime, Diagnostic & Discovery APIs**:
  * `POST /api/v1/apps/{appId}/authorize/can` & `/can-batch` (+ internal gRPC `CheckCan` / `CheckCanBatch`)
  * `POST /api/v1/apps/{appId}/authorize/permissions` — Discovers all permitted actions a principal holds on a resource in a single hydrated pass.
  * `POST /api/v1/apps/{appId}/authorize/explain` — Per-policy permit/forbid override trace, hydrated entity provenance, and `draftPolicies`/`draftSchema` dry-run testing.
  * `POST /api/v1/playground/evaluate` & `POST /api/v1/playground/generate` — Stateless sandbox returning a hierarchical **Cedar AST Decision Tree** and compiler-verified **Plain-English to Cedar Schema + Policies**.
  * `GET /api/v1/admin/audit-trail` & `GET /api/v1/admin/health/components` — Unified cross-app audit trail and live component health probes.
  * **Built-in API Docs**: Interactive REST **Swagger UI** (`/swagger`, `/openapi/v1.json`), **gRPC Server Reflection** (`:8081`), and browser **gRPC Reference** (`/grpc-docs`, `/grpc-docs/authz.proto`).
* **API-Managed Immutable Versioning & Instant Rollback**: Monotonic server-allocated versions (`v1..vN`) with O(1) rollback/activation across clustered pods via Redis Pub/Sub (`< 50 ms`).
* **Non-User M2M Principals & Zero-Drift Temporary JIT Roles**: Supports `ServicePrincipal` daemons, cross-app `ExternalApp` M2M callers, and short-lived temporary user roles enforced at wall-clock microsecond precision (`0 ms` stale window).
* **Two Standalone, Independently Deployed React 19 Apps & Docusaurus Portal**:
  * **Internal Platform Administrator Portal** (`apps/admin-portal`) — Internal-facing governance app: app registry, version diffing (`Monaco DiffEditor`), one-click rollback, M2M clients, and temporary JIT roles.
  * **Developer Policy Playground** (`apps/policy-playground`) — Developer-facing sandbox: 3-pane Cedar editor with an interactive `@xyflow/react` Decision Tree + Plain-English-to-Cedar generator.
  * **Docusaurus Documentation Site** (`docs-site/`) — Dedicated **Developer Integration** and **Cloud Administrator** guides.
* **Ultra-Lean Chiseled Containers & Clustered Deployment**:
  * Distroless `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` trimmed single-file containers + `--healthcheck` self-probe.
  * **BYO-Infrastructure Helm Chart** (`deploy/helm/rbac-v3`) with separate internal `adminIngress` and developer `playgroundIngress` + **Clustered Docker Compose** (`deploy/docker-compose/docker-compose.cluster.yml` with Envoy L7 LB + 3-node Apache Kafka KRaft).

## Deploy to Kubernetes with Helm (Published Docker Hub Images)

Pre-built, hardened distroless images are published on Docker Hub under **`narioinc89`** (`narioinc89/authz-api:1.0.0`, `narioinc89/authz-worker:1.0.0`, `narioinc89/admin-portal:1.0.0`, `narioinc89/policy-playground:1.0.0`, `narioinc89/docs-site:1.0.0`).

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
```

Deploy with Helm:

```bash
git clone https://github.com/narioinc/sentinel-v2.git
cd sentinel-v2

helm upgrade --install sentinel ./deploy/helm/rbac-v3 \
  --namespace sentinel --create-namespace \
  -f values-dev.yaml \
  --wait
```

Port-forward (or access via NodePort `30080` / `30081`):

```bash
kubectl -n sentinel port-forward svc/sentinel-rbac-v3-admin-ui-svc 8080:8080
kubectl -n sentinel port-forward svc/sentinel-rbac-v3-playground-ui-svc 8081:8080
```

* **Admin Portal**: `http://localhost:8080` (Swagger UI at `/swagger`)
* **Policy Playground**: `http://localhost:8081` (gRPC Docs at `/grpc-docs`)

### Option 2: Production Cluster (Bring-Your-Own Postgres, Redis, Kafka & OIDC)

Create `values-prod.yaml` referencing your pre-existing Kubernetes Secrets:

```yaml
image:
  repositoryPrefix: "narioinc89"
  tag: "1.0.0"

auth:
  enableDevHeaders: false
  authority: "https://idp.corp.example.com"
  audience: "sentinel-rbac-v3"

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
helm upgrade --install sentinel ./deploy/helm/rbac-v3 \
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

# 4. Build Docusaurus Documentation Site
cd docs-site && npm install && npm run build

# 5. Lint & Render Helm Chart (BYO Infrastructure Mode)
helm lint deploy/helm/rbac-v3
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete system design specification.
