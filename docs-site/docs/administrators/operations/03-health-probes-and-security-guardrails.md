---
id: ops-health-probes-security
title: Health Probes API & Security Guardrails
---

# Health Probes API & Multi-Tenant Security Guardrails

## 1. Kubernetes Liveness, Readiness & Component Health Endpoints

| Endpoint | Auth | Purpose | Behavior |
| --- | --- | --- | --- |
| `GET /healthz/live` | Anonymous | Kubernetes `livenessProbe` | Returns `200 OK` `{ "status": "Live", "role": "..." }` as long as the Kestrel process is responsive. |
| `GET /healthz/ready` | Anonymous | Kubernetes `readinessProbe` | Returns `503 Service Unavailable` until `StartupWarmupHostedService` completes DB schema initialization and pre-warms all active Cedar policy bundles (`ReadinessGate.IsReady = true`), preventing cold-start traffic spikes. |
| `GET /api/v1/admin/health/components` | `PlatformAdminOnly` | Admin Portal System Health Dashboard & synthetic monitoring | Actively probes all 6 platform subsystems and returns latency + telemetry. |

### Example `GET /api/v1/admin/health/components` Response

```json
{
  "overallStatus": "Healthy",
  "serverRole": "ControlPlane",
  "runtimeVersion": ".NET 10.0.15",
  "cedarLanguageVersion": "4.0",
  "checkedAtUtc": "2026-11-29T03:13:10.746Z",
  "uptimeSeconds": 10.6,
  "workingSetMb": 83.1,
  "registeredAppsCount": 3,
  "compiledBundlesCount": 4,
  "components": [
    {
      "name": "Cedar Policy Engine (MonoCloud.Cedar)",
      "category": "Engine",
      "status": "Healthy",
      "latencyMs": 0.675,
      "summary": "Native Rust FFI responsive (Cedar 4.0, 4 compiled tenant bundles warm)"
    },
    {
      "name": "PostgreSQL 16+ Policy & PIP Store",
      "category": "Database",
      "status": "Healthy",
      "latencyMs": 0.44,
      "summary": "PostgreSQL RW/RO connection pool healthy"
    },
    {
      "name": "Redis L2 HybridCache & Pub/Sub",
      "category": "Cache",
      "status": "Healthy",
      "latencyMs": 0.18,
      "summary": "Connected for L2 entity caching & active-version Pub/Sub fan-out"
    }
  ]
}
```

---

## 2. Multi-Tenant Security Guardrails

* **Namespace Containment**: `CedarBundleCompiler` rejects any schema or policy referencing entity types outside the application's registered `Namespace`.
* **AST & Payload Quotas**: Enforces maximum 256 KB policy/schema payload size and maximum 500 policies per bundle. Cedar's non-Turing-complete language guarantees linear-time evaluation with no infinite loops or regex DoS.
* **Application Scope Enforcement (`AppScopeEndpointFilter`)**: Every `/api/v1/apps/{appId}/*` route validates that the caller's OIDC token / API key matches `{appId}` (or is a registered M2M peer on `/authorize/*` only, never on Control Plane mutations).
* **Fail-Closed App Sub-Tenancy**: Passing an unregistered or `Suspended` `tenantId` at evaluation time **immediately denies access** (`allowed: false`) rather than falling back to `"default"`.
* **Strict Tenant Data Isolation**: PIP entities and role grants are partitioned by `(app_id, tenant_id)`. Only explicitly app-level (`_app`) entities and roles are shared across all tenants of an app; sibling tenants can never read or inherit each other's data.
* **Dual-Ingress UI Isolation**: `apps/admin-portal` (internal-only, behind `adminIngress` CIDR allowlist) and `apps/policy-playground` (developer-facing, behind `playgroundIngress`) are deployed as separate Deployments and Services.
