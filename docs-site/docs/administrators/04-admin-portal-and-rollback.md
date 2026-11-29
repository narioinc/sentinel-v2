---
id: admin-portal-and-rollback
title: 4. Admin Portal, Policy Profiles, Audit Trail & Health
---

# Operating the Internal Platform Admin Portal

The **Internal Platform Administrator Portal** (`apps/admin-portal`) is deployed as a strictly internal-facing React 19 application—physically separated from the developer-facing **Policy Playground** (`apps/policy-playground`) so administrative mutations can be isolated behind internal VPN/Ingress CIDR allowlists.

Top-bar navigation provides three primary operational views:
1. **Applications** — Policy Profiles, immutable versioning, instant rollbacks, App Sub-Tenants, and M2M / Temporary JIT Roles.
2. **Global Audit Trail** — Cross-application explorer of every policy change, authorization evaluation (`/can`, `/permissions`, `/explain`), and role grant.
3. **System Health** — Live component health dashboard probing Cedar FFI, PostgreSQL, Redis, Kafka, AI NL-to-Cedar, and the Async Audit Pipeline.

---

## 1. Server-Owned Versioning & Policy Profile Selector

* Application teams **cannot** specify, overwrite, or delete version numbers.
* Each application can maintain **1..N named Policy Profiles** (starting with `"default"`, plus custom profiles such as `"enterprise-readonly"`).
* Every `POST /api/v1/apps/{appId}/policies/{policyId}/bundles` call locks the `(app_id, policy_id)` row (`SELECT ... FOR UPDATE`), allocates `latest_version + 1`, writes an immutable snapshot to `policy_bundle_versions`, sets `active_version = latest_version`, and records a `Publish` entry in `policy_activation_history`.

### Switching Policy Profiles & Performing Zero-Downtime Rollbacks
1. Open the **Admin Portal** → **Applications** and select an application in the left sidebar.
2. Under **Policy Versions & Rollback**, use the **Policy Profile** dropdown at the top of the version list to switch between `"default"` and any named policy profiles registered under that app (each shows its active version, version count, and assigned tenant count).
3. Click any historical version (e.g., `v1` while `v2` is `ACTIVE`) and keep **Diff vs Active** checked to inspect the side-by-side Monaco diff.
4. Click **Set v1 as Active**, enter a mandatory compliance/incident reason, and confirm:
   * `app_policies.active_version` (and `apps.active_version` for `"default"`) updates atomically (`v2` is preserved permanently).
   * Redis Pub/Sub broadcasts `rbac_v3:active-version-changed` (`appId|policyId|version`) so every `authz-pdp-api` pod switches its active pointer in `< 50 ms`.

![Admin Portal — Policy Versions, Policy Profile Selector & Instant Rollback](/img/admin-policy-versions.png)

## 2. Managing App Sub-Tenants (N:1 Policy Assignment)

Under the **Tenants & Policy Profiles** tab inside any application:
* **Create Policy Profiles**: Add new named policy profiles (e.g., `eu-gdpr-strict`) under the app.
* **Register & Reassign Tenants**: Add app sub-tenants (`tenant_acme`, `tenant_globex`, `tenant_bigbank`) and assign any number of tenants to the **same** policy profile (N:1).
* **Live Status Toggle (`Active` / `Suspended`)**: Suspend a tenant with one click—Redis Pub/Sub (`rbac_v3:tenant-policy-assigned`) propagates immediately, causing PDP pods to **fail-closed (Deny)** all requests for that tenant.

![Admin Portal — Tenants & N:1 Policy Profiles](/img/admin-tenants-policies.png)

## 3. Global Audit Trail View

Click **Global Audit Trail** in the top navigation bar to inspect events across **all registered applications** (powered by `GET /api/v1/admin/audit-trail`):
* Filter by **Application** (`All Applications` or a specific app), **Category** (`PolicyChange`, `PolicyEvaluation`, `RoleGrant`), **Outcome** (`Allow`, `Deny`, `Success`, `Revoked`), and free-text search (actor, principal, resource, tenant, or policy ID).
* View real-time KPI cards (Total Events, Policy Changes, Evaluations Allowed/Denied, Role Grants, and Average Evaluation Latency in `ms`) with optional auto-refresh.

![Admin Portal — Cross-Application Global Audit Trail](/img/admin-audit-trail.png)

## 4. System Health Dashboard View

Click **System Health** in the top navigation bar (powered by `GET /api/v1/admin/health/components`) to monitor:
* **Host Telemetry**: Overall status (`Healthy` / `Degraded` / `Unhealthy`), server role, `.NET` runtime version, Cedar language version (`4.0`), uptime, working set memory (MB), registered apps count, and warm compiled bundles count.
* **Live Component Probes**: Individual status cards with probe latency (`ms`) and diagnostic metadata for:
  * **Cedar Policy Engine (`MonoCloud.Cedar`)** — live native Rust FFI self-test
  * **PostgreSQL 16+ / In-Memory Store** — live `SELECT 1` connection pool ping
  * **Redis L2 HybridCache & Pub/Sub** — live `PING` latency or `Disabled`
  * **Apache Kafka (Asset Event Stream)** — `Healthy` or `Disabled`
  * **AI NL-to-Cedar Synthesis Engine** — `ExternalLLM` or `DeterministicOffline`
  * **Async Audit Trail Pipeline** — channel queue depth and total recorded evaluations

![Admin Portal — System Health Dashboard](/img/admin-system-health.png)
