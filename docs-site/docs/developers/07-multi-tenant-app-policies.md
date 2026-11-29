---
id: multi-tenant-app-policies
title: 7. Multi-Tenant App Policies (N:1 Policy Profiles)
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Multi-Tenant App Policies & App-Level Shared Entities

While each registered **Application** is a top-level tenant of Sentinel RBAC v3, SaaS applications frequently serve **their own sub-tenants** (customers, organizations, or workspaces) that need different authorization rules.

Sentinel RBAC v3 models this cleanly with a **many-to-one (N:1)** relationship between **App Tenants** and **Named Policy Profiles**:

```mermaid
flowchart LR
    App["App (app_brand_dam)"]
    P1["Policy Profile: default (v2)"]
    P2["Policy Profile: enterprise-readonly (v1)"]
    T1["Tenant: tenant_acme"]
    T2["Tenant: tenant_globex"]
    T3["Tenant: tenant_bigbank"]
    T1 -->|assignedPolicyId| P1
    T2 -->|assignedPolicyId| P1
    T3 -->|assignedPolicyId| P2
    App --> P1
    App --> P2
```

## Key Design Guarantees

1. **Single-Policy Apps Require Zero Changes**: Every registered app automatically gets a `"default"` Policy Profile. Calling `/authorize/can` without `tenantId` evaluates against `"default"` using app-level (`_app`) entities and roles.
2. **N:1 Policy Sharing (`O(Policies)` Memory)**: Multiple tenants can be assigned to the same `policyId`. `TenantPolicyCache` compiles and caches Cedar bundles by `(AppId, PolicyId, Version)` — so 10,000 tenants sharing 5 policy profiles consume only 5 compiled Cedar bundles in RAM.
3. **Fail-Closed on Unregistered or Suspended Tenants**: If a runtime authorization call includes a `tenantId` that is **not registered** under the app or has `status: "Suspended"`, the PDP **immediately denies access (`allowed: false`)** and records the denied event in the audit trail.
4. **App-Level (`_app`) Shared Roles & Entities**:
   * Entities and role grants created without a `tenantId` (stored under `tenantId = "_app"`) are **visible across all tenants** of that application.
   * Entities and role grants created with a specific `tenantId` are **strictly isolated** to that tenant (and take precedence over an `_app` entity with the same `(entityType, entityId)`). Sibling tenants never see each other's entities or roles.

---

## 1. Create a Named Policy Profile & Publish a Version

```bash
# Create a new policy profile under app_brand_dam
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/policies \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{
    "policyId": "enterprise-readonly",
    "displayName": "Enterprise Strict Read-Only",
    "description": "Allows View only; blocks EditMetadata and Delete."
  }'

# Publish v1 of that policy profile
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/policies/enterprise-readonly/bundles \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{
    "schema": "namespace BrandDamApp { ... }",
    "policies": "@id(\"enterprise-view-only\") permit(principal in BrandDamApp::Role::\"Editor\", action == BrandDamApp::Action::\"View\", resource is BrandDamApp::Asset);",
    "changeNotes": "Initial enterprise read-only policy"
  }'
```

## 2. Register App Tenants & Assign Policies (N:1)

```bash
# Assign two tenants to share "default"
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/tenants \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{ "tenantId": "tenant_acme", "displayName": "Acme Corp", "assignedPolicyId": "default" }'

curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/tenants \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{ "tenantId": "tenant_globex", "displayName": "Globex Media", "assignedPolicyId": "default" }'

# Assign a regulated tenant to "enterprise-readonly"
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/tenants \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{ "tenantId": "tenant_bigbank", "displayName": "BigBank Regulated", "assignedPolicyId": "enterprise-readonly" }'
```

Reassign a tenant's policy (or suspend/reactivate it) at any time — Redis Pub/Sub (`rbac_v3:tenant-policy-assigned`) propagates the change across all PDP pods in milliseconds:

```bash
curl -X PUT http://localhost:8080/api/v1/apps/app_brand_dam/tenants/tenant_globex/policy \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{ "assignedPolicyId": "enterprise-readonly", "status": "Active" }'
```

## 3. Evaluating with `tenantId`

Pass optional `tenantId` on `/authorize/can`, `/authorize/can-batch`, `/authorize/permissions`, or `/authorize/explain`:

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
var resp = await http.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", new
{
    tenantId = "tenant_bigbank",
    principal = new { type = "User", id = "alice" },
    action = "EditMetadata",
    resource = new { type = "Asset", id = "hero-banner-q4" }
});
resp.EnsureSuccessStatusCode();
Console.WriteLine(await resp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

resp = requests.post(
    "http://localhost:8080/api/v1/apps/app_brand_dam/authorize/can",
    headers={"Content-Type": "application/json", "X-App-Id": "app_brand_dam"},
    json={
        "tenantId": "tenant_bigbank",
        "principal": {"type": "User", "id": "alice"},
        "action": "EditMetadata",
        "resource": {"type": "Asset", "id": "hero-banner-q4"},
    },
    timeout=3,
)
resp.raise_for_status()
print(resp.json())
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const resp = await fetch("http://localhost:8080/api/v1/apps/app_brand_dam/authorize/can", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-App-Id": "app_brand_dam" },
  body: JSON.stringify({
    tenantId: "tenant_bigbank",
    principal: { type: "User", id: "alice" },
    action: "EditMetadata",
    resource: { type: "Asset", id: "hero-banner-q4" },
  }),
});
if (!resp.ok) throw new Error(await resp.text());
console.log(await resp.json());
```

  </TabItem>
</Tabs>

The response includes both `policyId` and `tenantId` so callers and audit logs can trace exactly which policy profile evaluated the decision:

```json
{
  "allowed": false,
  "decision": "Deny",
  "policyId": "enterprise-readonly",
  "policyVersion": 1,
  "tenantId": "tenant_bigbank",
  "determiningPolicies": [],
  "errors": [],
  "evaluationDurationMs": 0.412
}
```

## 4. App-Level (`_app`) vs. Tenant-Scoped Roles & Entities

* **Omit `tenantId`** in `PUT /entities`, `POST /principals/.../roles`, or `POST /principals/.../temporary-roles` to store the entity or role at the **app level (`_app`)** — automatically visible to every tenant under that app.
* **Provide `tenantId`** in the request body to scope that entity or role strictly to that single tenant.
