---
id: api-entities-schemas-policies
title: Schemas, Policy Profiles & Versions
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Cedar Schema, Policy Profiles (`AppPolicy`) & Immutable Versions (`PolicyBundleVersion`)

Sentinel RBAC v3 separates **what policy stream an app maintains** (`AppPolicy`) from the **immutable compiled snapshots** (`PolicyBundleVersion`) published to that stream.

## Entity Model & Service Lifecycle

1. **Cedar Schema (`.cedarschema`)**: Declares your application's `entity` types (principals, roles, containers, resources), their parent hierarchies (`in [...]`), typed attributes (`String`, `Long`, `Bool`, `Set<T>`, `ipaddr`), and `action` signatures (`appliesTo`). Used by `CedarBundleCompiler` at publish time to strictly type-check policies and by `TimeAwareEntitySliceHydrator` at runtime to coerce JSON attributes into Cedar values.
2. **Policy Profile (`AppPolicy`)**: Keyed by `(appId, policyId)`. Every app starts with `"default"` and can create additional named profiles (e.g., `"enterprise-readonly"`). Tracks `activeVersion` and `latestVersion`.
3. **Immutable Version (`PolicyBundleVersion`)**: Keyed by `(appId, policyId, version)`. Never modified or deleted. Contains `schemaSource`, `normalizedSchemaJson`, `policiesSource`, `checksumSha256`, `registeredEntityTypes`, `registeredActions`, `changeNotes`, and `createdBy`.
4. **Activation History (`PolicyActivationRecord`)**: Immutable audit log of every `Publish`, `Rollback`, and `RollForward` event.
5. **Runtime Caching (`TenantPolicyCache`)**: Compiles `(appId, policyId, version)` into a `CompiledTenantPolicyBundle` once in RAM and broadcasts active-version switches over Redis Pub/Sub (`rbac_v3:active-version-changed`).

## Publishing a Policy Bundle & Rolling Back

* **Create Policy Profile**: `POST /api/v1/apps/{appId}/policies`
* **Publish Next Version**: `POST /api/v1/apps/{appId}/policies/{policyId}/bundles` (or `/policy-bundles` for `"default"`)
* **List / Inspect Versions**: `GET /api/v1/apps/{appId}/policies/{policyId}/versions`
* **Instant Rollback / Roll-Forward**: `POST /api/v1/apps/{appId}/policies/{policyId}/versions/{version}/activate`

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-App-Id", "app_brand_dam");

var publishResp = await http.PostAsJsonAsync(
    "/api/v1/apps/app_brand_dam/policies/default/bundles",
    new
    {
        schema = """
            namespace BrandDamApp {
              entity Role;
              entity User in [Role];
              entity Asset { isArchived: Bool };
              action "View", "EditMetadata" appliesTo { principal: [User], resource: [Asset] };
            }
            """,
        policies = """
            @id("editor-view")
            permit(principal in BrandDamApp::Role::"Editor", action == BrandDamApp::Action::"View", resource is BrandDamApp::Asset);
            """,
        changeNotes = "Add strict Editor view rule"
    });
publishResp.EnsureSuccessStatusCode();
Console.WriteLine(await publishResp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

BASE_URL = "http://localhost:8080"
HEADERS = {"Content-Type": "application/json", "X-App-Id": "app_brand_dam"}

schema = """
namespace BrandDamApp {
  entity Role;
  entity User in [Role];
  entity Asset { isArchived: Bool };
  action "View", "EditMetadata" appliesTo { principal: [User], resource: [Asset] };
}
"""
policies = """
@id("editor-view")
permit(principal in BrandDamApp::Role::"Editor", action == BrandDamApp::Action::"View", resource is BrandDamApp::Asset);
"""

resp = requests.post(
    f"{BASE_URL}/api/v1/apps/app_brand_dam/policies/default/bundles",
    headers=HEADERS,
    json={"schema": schema, "policies": policies, "changeNotes": "Add strict Editor view rule"},
    timeout=5,
)
resp.raise_for_status()
print(resp.json())
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const BASE_URL = "http://localhost:8080";

const resp = await fetch(`${BASE_URL}/api/v1/apps/app_brand_dam/policies/default/bundles`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-App-Id": "app_brand_dam",
  },
  body: JSON.stringify({
    schema: `namespace BrandDamApp {
      entity Role;
      entity User in [Role];
      entity Asset { isArchived: Bool };
      action "View", "EditMetadata" appliesTo { principal: [User], resource: [Asset] };
    }`,
    policies: `@id("editor-view")
      permit(principal in BrandDamApp::Role::"Editor", action == BrandDamApp::Action::"View", resource is BrandDamApp::Asset);`,
    changeNotes: "Add strict Editor view rule",
  }),
});

if (!resp.ok) throw new Error(await resp.text());
console.log(await resp.json());
```

  </TabItem>
</Tabs>
