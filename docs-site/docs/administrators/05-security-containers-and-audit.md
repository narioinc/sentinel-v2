---
id: security-containers-and-audit
title: 5. Distroless Containers, Audit Trail API & Health Probes
---

# Distroless Containers, Unified Audit Trail & System Health APIs

## 1. Ultra-Optimized Chiseled `.NET 10` & Standalone UI Containers

All service containers are engineered for minimal image size, fast HPA pod pull times, and minimal CVE surface area:

| Image | Base Image | Verified Size | Notes |
| --- | --- | --- | --- |
| `rbac-v3/authz-api:1.0.0` | `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` | **~41 MB** | No shell, no `apt`, no `curl`, no `librdkafka` |
| `rbac-v3/authz-worker:1.0.0` | `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` | **~63 MB** | Isolates `Confluent.Kafka` (`librdkafka`) |
| `rbac-v3/admin-portal:1.0.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~12 MB** | Internal-only Admin Portal + `/api/` reverse proxy |
| `rbac-v3/policy-playground:1.0.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~12 MB** | Developer-facing Playground + `/api/` reverse proxy |
| `rbac-v3/docs-site:1.0.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~18 MB** | Static Docusaurus v3 portal |

Key `.NET 10` optimizations:
* **Distroless Chiseled Base (`10.0-noble-chiseled`)**: ~16 MB OS layer with `glibc` (required by `MonoCloud.Cedar` Rust FFI), `libssl3`, `ca-certificates`, and non-root UID `1654`.
* **`InvariantGlobalization=true`**: Eliminates ~28 MB of `libicu` binaries.
* **Target-RID Native Binary Stripping (`-r linux-$TARGETARCH` + `strip --strip-unneeded`)**: Prunes cross-OS binaries and debug symbols.
* **Partial IL Trimming + Compressed Single-File**: Uses `PublishTrimmed=true` (`TrimMode=partial`), `JsonSerializerIsReflectionEnabledByDefault=true`, `<TrimmerRootAssembly>` preservation for contracts/domain/infrastructure, and `IncludeNativeLibrariesForSelfExtract=false` (compatible with Kubernetes `readOnlyRootFilesystem: true`).
* **Zero-`curl` Self-Healthcheck CLI Flag**: Both `.NET` binaries support `--healthcheck` so no shell or `curl` is needed.

---

## 2. Unified Audit Trail APIs

Every policy mutation (`Publish`, `Rollback`, `RollForward`), PDP evaluation (`/can`, `/permissions`, non-draft `/explain`, and fail-closed tenant denials), and role grant (`Permanent`, `Temporary`, `Revoked`) is captured and queryable via two endpoints:

* **Cross-Application Audit Trail (Platform Admin Only)**:
  ```bash
  GET /api/v1/admin/audit-trail?appId=&tenantId=&category=All&outcome=All&search=&limit=200
  ```
* **Application-Scoped Audit Trail**:
  ```bash
  GET /api/v1/apps/{appId}/audit-trail?tenantId=&category=PolicyEvaluation&outcome=Deny&limit=100
  ```

Every `PolicyEvaluation` event records `appId`, optional `tenantId`, resolved `policyId`, `policyVersion`, `principalUid`, `action`, `resourceUid`, `outcome` (`Allow`/`Deny`), `determiningPolicies`, and `durationMs`—enqueued non-blockingly via `System.Threading.Channels` and batch-flushed by `AuditFlushWorker`.

---

## 3. System Health Dashboard API

Platform administrators and external monitoring systems can query real-time component health:

```bash
GET /api/v1/admin/health/components
```

Returns `overallStatus`, `.NET` runtime version, Cedar language version, process uptime, working set MB, registered apps count, warm compiled bundle count, and per-component probes (`Engine`, `Database`, `Cache`, `Messaging`, `AI`, `Pipeline`) with latency in milliseconds.

---

## 4. Multi-Tenant Security Guardrails
* **AST & Bundle Quotas**: Enforces max 256 KB policy/schema payload, max 500 policies per bundle, namespace containment (`namespace <AppNamespace>`), and linear-time Cedar evaluation.
* **Fail-Closed Sub-Tenancy**: Any evaluation request containing an unregistered or suspended `tenantId` is denied immediately without falling back to the app's default policy.
* **Strict Entity & Role Isolation**: Tenant-scoped entities and role grants never leak across sibling tenants; only explicitly app-level (`_app`) entities and roles are shared across all tenants of an app.
