---
id: api-entities-principals-roles
title: PIP Entities, Principals & Role Grants
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# PIP Entities (`StoredEntity`), Principals & Role Grants (`PrincipalRoleGrant`)

At evaluation time, `TimeAwareEntitySliceHydrator` hydrates only the minimal slice of entities and role grants needed for the incoming `(Principal, Resource)` pair, caching it in `HybridCache` (L1 + Redis L2) under `pip:{appId}:{tenantScope}:{entityType}:{entityId}`.

## Entity Types & Scoping Rules

| Entity | Backing Table | How the API Services Use It |
| --- | --- | --- |
| **`StoredEntity`** | `authz_entities` | Stores Users, ServicePrincipals, ExternalApps, Folders, and Assets with `parentRefs` (for recursive ancestor traversal) and `attributes` JSON. |
| **`PrincipalRoleGrant`** | `principal_role_grants` | Stores `Permanent` and `Temporary` (JIT) role bindings with `validFromUtc`, `expiresAtUtc`, and `status` (`Active`/`Expired`/`Revoked`). Filtered at exact evaluation time (`expiresAtUtc > now`) for **zero-drift expiry**. |
| **`M2mClientRegistration`** | `app_m2m_clients` | Maps an OAuth2 `client_id` to an `ExternalApp` or `ServicePrincipal` allowed to call a target app's `/authorize/*` endpoints. |

### App-Level (`_app`) vs. Tenant-Scoped Visibility
* **Omit `tenantId`** (stored as `"_app"`): Visible across **all tenants** of the application. Ideal for shared roles, global assets, or cross-tenant service principals.
* **Include `tenantId`**: Strictly isolated to that tenant. Overrides an `"_app"` entity of the same `(entityType, entityId)` and never leaks to sibling tenants.

## Syncing Entities & Granting Roles

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-App-Id", "app_brand_dam");

// 1. Sync an app-wide Folder + Asset hierarchy (omit tenantId => "_app" shared scope)
await http.PutAsJsonAsync("/api/v1/apps/app_brand_dam/entities", new
{
    entities = new object[]
    {
        new { type = "Folder", id = "emea-2026" },
        new
        {
            type = "Asset",
            id = "banner-01",
            parents = new[] { new { type = "Folder", id = "emea-2026" } },
            attributes = new { owner = "alice", isArchived = false }
        }
    }
});

// 2. Grant a tenant-scoped temporary JIT role (expires automatically in 30 minutes)
var grantResp = await http.PostAsJsonAsync(
    "/api/v1/apps/app_brand_dam/principals/User/bob/temporary-roles",
    new
    {
        roleId = "Publisher",
        durationMinutes = 30,
        reason = "INC-4821: Urgent campaign launch",
        tenantId = "tenant_acme"
    });
grantResp.EnsureSuccessStatusCode();
Console.WriteLine(await grantResp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

BASE_URL = "http://localhost:8080"
HEADERS = {"Content-Type": "application/json", "X-App-Id": "app_brand_dam"}

# 1. Sync app-wide Folder + Asset hierarchy (visible to all tenants)
requests.put(
    f"{BASE_URL}/api/v1/apps/app_brand_dam/entities",
    headers=HEADERS,
    json={
        "entities": [
            {"type": "Folder", "id": "emea-2026"},
            {
                "type": "Asset",
                "id": "banner-01",
                "parents": [{"type": "Folder", "id": "emea-2026"}],
                "attributes": {"owner": "alice", "isArchived": False},
            },
        ]
    },
    timeout=5,
).raise_for_status()

# 2. Grant a tenant-scoped temporary JIT role
resp = requests.post(
    f"{BASE_URL}/api/v1/apps/app_brand_dam/principals/User/bob/temporary-roles",
    headers=HEADERS,
    json={
        "roleId": "Publisher",
        "durationMinutes": 30,
        "reason": "INC-4821: Urgent campaign launch",
        "tenantId": "tenant_acme",
    },
    timeout=5,
)
resp.raise_for_status()
print(resp.json())
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const BASE_URL = "http://localhost:8080";
const headers = { "Content-Type": "application/json", "X-App-Id": "app_brand_dam" };

// 1. Sync app-wide Folder + Asset hierarchy
await fetch(`${BASE_URL}/api/v1/apps/app_brand_dam/entities`, {
  method: "PUT",
  headers,
  body: JSON.stringify({
    entities: [
      { type: "Folder", id: "emea-2026" },
      {
        type: "Asset",
        id: "banner-01",
        parents: [{ type: "Folder", id: "emea-2026" }],
        attributes: { owner: "alice", isArchived: false },
      },
    ],
  }),
});

// 2. Grant a tenant-scoped temporary JIT role
const resp = await fetch(`${BASE_URL}/api/v1/apps/app_brand_dam/principals/User/bob/temporary-roles`, {
  method: "POST",
  headers,
  body: JSON.stringify({
    roleId: "Publisher",
    durationMinutes: 30,
    reason: "INC-4821: Urgent campaign launch",
    tenantId: "tenant_acme",
  }),
});
if (!resp.ok) throw new Error(await resp.text());
console.log(await resp.json());
```

  </TabItem>
</Tabs>
