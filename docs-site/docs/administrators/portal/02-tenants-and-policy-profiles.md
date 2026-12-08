---
id: admin-portal-tenants
title: Tenants & N:1 Policy Profiles
---

# Admin Portal: Tenants & N:1 Policy Profiles

The **Tenants & Policy Profiles** tab (`Applications` → select an app → **Tenants & Policy Profiles**) lets administrators manage multiple named Policy Profiles per application and bind any number of application sub-tenants to a shared policy (**N:1 assignment**).

![Admin Portal — Tenants & N:1 Policy Profiles](/img/admin-tenants-policies.png)

---

## UI Elements & Administrator Capabilities

| UI Element | Location | What the Administrator Can Do | Backing API |
| --- | --- | --- | --- |
| **Policy Profiles** list | Left card | Displays every Policy Profile under the selected app (`default` plus custom profiles like `enterprise-readonly`), showing `DEFAULT` badge, active version (`vN active`), total version count, description, and **how many tenants share that policy**. | `GET /api/v1/apps/{appId}/policies` |
| **Create Policy Profile** form | Bottom of left card | Creates a new named Policy Profile (`policyId`, `displayName`, optional `description`). Once created, switch to **Policy Versions & Rollback** to publish `v1` of that profile. | `POST /api/v1/apps/{appId}/policies` |
| **Application Tenants** table | Right card | Lists all registered sub-tenants (`displayName` and `tenantId`) for the app, their assigned Policy Profile, effective policy version (`vN`), and live `Active`/`Suspended` status. | `GET /api/v1/apps/{appId}/tenants` |
| **Assigned Policy (N:1)** dropdown | Per-tenant row | Immediately reassigns a tenant from one Policy Profile to another (e.g., moving `tenant_globex` from `default` to `enterprise-readonly`). Multiple tenants can select the exact same policy profile. | `PUT /api/v1/apps/{appId}/tenants/{tenantId}/policy` |
| **Status toggle pill (`Active` / `Suspended`)** | Per-tenant row | One-click toggle to suspend or reactivate a tenant. Suspending a tenant immediately enforces **fail-closed denial** on all PDP pods for that `tenantId`. | `PUT /api/v1/apps/{appId}/tenants/{tenantId}/policy` |
| **Add Tenant** bar (`Tenant ID`, `Display Name`, `Assign Policy`, `Add`) | Bottom of right card | Registers a new sub-tenant under the app and immediately binds it to the selected Policy Profile. | `POST /api/v1/apps/{appId}/tenants` |
| **Refresh** button | Top-right banner | Re-fetches live Policy Profiles and Tenant assignments from the Control Plane. | `GET /policies`, `GET /tenants` |

---

## Operational Semantics & Guardrails

* **Memory Efficiency (`O(Policies)` RAM)**: Because `TenantPolicyCache` caches compiled Cedar bundles by `(AppId, PolicyId, Version)`, assigning 1,000 tenants to `"default"` compiles and caches the bundle only **once**.
* **Fail-Closed Sub-Tenancy**: Any runtime `/authorize/*` request passing an unregistered or `Suspended` `tenantId` is immediately **Denied** (`allowed: false`) and recorded in the audit trail. Requests that *omit* `tenantId` evaluate against the app's `"default"` policy.
* **Instant Cluster Sync**: Every tenant creation, policy reassignment, or suspension publishes to Redis Pub/Sub channel `sentinel:tenant-policy-assigned` so all `authz-pdp-api` pods update their in-memory tenant routing table in milliseconds.
* **App-Level (`_app`) Shared Entities & Roles**: Roles and entities stored without a `tenantId` remain visible across all active tenants of the application.
