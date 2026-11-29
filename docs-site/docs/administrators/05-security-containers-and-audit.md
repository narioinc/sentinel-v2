---
id: security-containers-and-audit
title: 5. Distroless Container Optimization & Security
---

# Distroless Container Optimization, Security & Auditing

## 1. Ultra-Optimized Chiseled `.NET 10` Container Images
All `.NET 10` service containers (`authz-pdp-api`, `authz-control-api`, and `authz-worker`) are engineered for minimal image size, fast HPA pod pull times, and minimal CVE surface area:

* **Distroless Chiseled Base (`mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled`)**: ~16 MB OS layer containing only `glibc`, `libssl3`, `ca-certificates`, and non-root UID `1654`—**no shell (`sh`/`bash`), no `apt`, and no `curl`**.
* **`InvariantGlobalization=true`**: Eliminates ~28 MB of `libicu` binaries.
* **Target-RID Native Binary Stripping (`-r linux-$TARGETARCH` + `strip --strip-unneeded`)**: Prunes cross-OS (`win-*`, `osx-*`) native binaries from `MonoCloud.Cedar` and strips debug symbols from `.so` libraries.
* **Isolated Kafka Native Dependency**: `Confluent.Kafka` (`librdkafka`) lives in `Platform.Authz.Messaging.Kafka` referenced **only** by `Platform.Authz.Worker`, keeping `librdkafka` (~18 MB) completely out of API pods.
* **Partial IL Trimming + Compressed Single-File**: Uses `PublishTrimmed=true` (`TrimMode=partial`), `PublishSingleFile=true`, `EnableCompressionInSingleFile=true`, and `IncludeNativeLibrariesForSelfExtract=false` (compatible with Kubernetes `readOnlyRootFilesystem: true`).
* **Zero-`curl` Self-Healthcheck CLI Flag**: Both executables support `--healthcheck` (`ENTRYPOINT ["/app/Platform.Authz.Api", "--healthcheck"]` in Docker Compose healthchecks) so zero OS utilities need to be installed.

## 2. Multi-Tenant Guardrails & SIEM Auditing
* **AST & Bundle Quotas**: Enforces max 256 KB policy/schema payload, max 500 policies per app, namespace containment (`namespace <AppNamespace>`), and guaranteed linear-time Cedar termination (no loops or recursion).
* **PostgreSQL Row-Level Security (RLS)**: Tenant tables enforce `app_id` isolation alongside API-layer `AppScopeEndpointFilter`.
* **Non-Blocking Audit Pipeline**: Every `/can` evaluation enqueues an `AuditDecisionRecord` (`TimestampUtc`, `AppId`, `PolicyVersion`, `PrincipalUid`, `Action`, `ResourceUid`, `Allowed`, `DeterminingPolicies`, `DurationMs`) to a bounded `System.Threading.Channels` queue flushed in batches by `AuditFlushWorker`.
