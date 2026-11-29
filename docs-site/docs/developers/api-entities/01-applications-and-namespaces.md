---
id: api-entities-applications
title: Applications & Namespaces
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Application (`RegisteredApp`) & Cedar Namespace

An **Application** is the top-level tenant boundary inside Sentinel RBAC v3. Every application owns a globally unique `appId` and a globally unique Cedar `namespace` (for example, `BrandDamApp` or `GridTelemetryApp`).

## Entity Fields & API Utilization

| Field | Type | How the API Services Use It |
| --- | --- | --- |
| `appId` | `string` (PK) | Partition key across PostgreSQL tables, Redis Pub/Sub channels, `HybridCache` keys, and `AppScopeEndpointFilter` isolation. |
| `namespace` | `string` (Unique) | Enforced by `CedarBundleCompiler`: every entity type, action, and policy rule in a bundle must reside inside `namespace <Namespace>`. |
| `defaultPolicyId` | `string` | Defaults to `"default"`. Auto-created on registration so single-policy apps work without creating sub-tenants. |
| `activeVersion` / `latestVersion` | `long` | Server-owned pointers mirroring the active and latest immutable version of the `"default"` policy profile. |
| `engineType` | `string` | Authorization engine identifier (`"cedar"`). |

## Registering & Listing Applications

* **Register**: `POST /api/v1/admin/apps` (`PlatformAdminOnly`) — creates the `apps` row and auto-provisions the `"default"` `app_policies` row in a single PostgreSQL transaction.
* **List**: `GET /api/v1/admin/apps` — returns `AppSummaryDto[]` including 24-hour check metrics and rollback status.

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-Platform-Admin-Key", Environment.GetEnvironmentVariable("PLATFORM_ADMIN_KEY")!);

var resp = await http.PostAsJsonAsync("/api/v1/admin/apps", new
{
    appId = "app_invoice_hub",
    @namespace = "InvoiceHubApp",
    displayName = "Enterprise Invoice Hub",
    description = "Multi-tenant AP/AR invoice approvals."
});
resp.EnsureSuccessStatusCode();
var created = await resp.Content.ReadAsStringAsync();
Console.WriteLine(created);
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import os
import requests

BASE_URL = "http://localhost:8080"
HEADERS = {
    "Content-Type": "application/json",
    "X-Platform-Admin-Key": os.environ["PLATFORM_ADMIN_KEY"],
}

resp = requests.post(
    f"{BASE_URL}/api/v1/admin/apps",
    headers=HEADERS,
    json={
        "appId": "app_invoice_hub",
        "namespace": "InvoiceHubApp",
        "displayName": "Enterprise Invoice Hub",
        "description": "Multi-tenant AP/AR invoice approvals.",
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

const resp = await fetch(`${BASE_URL}/api/v1/admin/apps`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-Platform-Admin-Key": process.env.PLATFORM_ADMIN_KEY!,
  },
  body: JSON.stringify({
    appId: "app_invoice_hub",
    namespace: "InvoiceHubApp",
    displayName: "Enterprise Invoice Hub",
    description: "Multi-tenant AP/AR invoice approvals.",
  }),
});

if (!resp.ok) throw new Error(await resp.text());
console.log(await resp.json());
```

  </TabItem>
</Tabs>
