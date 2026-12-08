---
id: api-entities-tenants
title: App Sub-Tenants (AppTenant)
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# App Sub-Tenants (`AppTenant`)

An **`AppTenant`** represents a customer, organization, or workspace *inside* a registered application. Multiple tenants under the same app can reference the same `AppPolicy` (**N:1 relationship**).

## Entity Fields & Runtime Behavior

| Field | Type | How the API Services Use It |
| --- | --- | --- |
| `appId` + `tenantId` | `string` (PK) | Uniquely identifies the sub-tenant (`"_app"` is reserved for app-wide shared entities/roles). |
| `assignedPolicyId` | `string` (FK) | Points to any `AppPolicy` under the same `appId`. Multiple tenants can share one `policyId` and one compiled Cedar bundle in RAM. |
| `pinnedVersion` | `long?` | Optional. When `null`, the tenant automatically tracks `app_policies.active_version`. Set to a specific version number for canary/pinned rollouts. |
| `status` | `"Active" \| "Suspended"` | Checked on every PDP request. Suspended or unregistered `tenantId` values are **denied immediately (fail-closed)**. |

## Registering & Reassigning Tenants

* **Register / Update Tenant**: `POST /api/v1/apps/{appId}/tenants`
* **List Tenants**: `GET /api/v1/apps/{appId}/tenants`
* **Reassign Policy or Suspend/Activate**: `PUT /api/v1/apps/{appId}/tenants/{tenantId}/policy` (broadcasts `sentinel:tenant-policy-assigned` via Redis Pub/Sub to all PDP pods)

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-App-Id", "app_brand_dam");

// 1. Register a tenant assigned to the shared "default" policy profile
var regResp = await http.PostAsJsonAsync("/api/v1/apps/app_brand_dam/tenants", new
{
    tenantId = "tenant_contoso",
    displayName = "Contoso Corp",
    assignedPolicyId = "default"
});
regResp.EnsureSuccessStatusCode();

// 2. Later reassign the tenant to "enterprise-readonly" without duplicating policies
var assignResp = await http.PutAsJsonAsync(
    "/api/v1/apps/app_brand_dam/tenants/tenant_contoso/policy",
    new { assignedPolicyId = "enterprise-readonly", status = "Active" });
assignResp.EnsureSuccessStatusCode();
Console.WriteLine(await assignResp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

BASE_URL = "http://localhost:8080"
HEADERS = {"Content-Type": "application/json", "X-App-Id": "app_brand_dam"}

# 1. Register a tenant assigned to the shared "default" policy profile
requests.post(
    f"{BASE_URL}/api/v1/apps/app_brand_dam/tenants",
    headers=HEADERS,
    json={"tenantId": "tenant_contoso", "displayName": "Contoso Corp", "assignedPolicyId": "default"},
    timeout=5,
).raise_for_status()

# 2. Reassign to "enterprise-readonly"
resp = requests.put(
    f"{BASE_URL}/api/v1/apps/app_brand_dam/tenants/tenant_contoso/policy",
    headers=HEADERS,
    json={"assignedPolicyId": "enterprise-readonly", "status": "Active"},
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

// 1. Register a tenant assigned to the shared "default" policy profile
await fetch(`${BASE_URL}/api/v1/apps/app_brand_dam/tenants`, {
  method: "POST",
  headers,
  body: JSON.stringify({
    tenantId: "tenant_contoso",
    displayName: "Contoso Corp",
    assignedPolicyId: "default",
  }),
});

// 2. Reassign to "enterprise-readonly"
const resp = await fetch(`${BASE_URL}/api/v1/apps/app_brand_dam/tenants/tenant_contoso/policy`, {
  method: "PUT",
  headers,
  body: JSON.stringify({ assignedPolicyId: "enterprise-readonly", status: "Active" }),
});
if (!resp.ok) throw new Error(await resp.text());
console.log(await resp.json());
```

  </TabItem>
</Tabs>
