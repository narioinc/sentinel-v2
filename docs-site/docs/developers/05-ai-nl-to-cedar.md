---
id: ai-nl-to-cedar
title: 5. Plain-English to Cedar Schema & Policy Generator
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Plain-English to Cedar Schema & Policy Authoring

When onboarding a new application or designing an authorization model from scratch, Sentinel RBAC v3 translates plain-English business requirements into **both a compiler-verified Cedar Schema (`.cedarschema`) and Cedar Policies (`.cedar`)**.

:::tip Strictly Non-Mutating
Neither generator endpoint ever saves, versions, or activates policies (`"persisted": false`). Both return the compiler-validated `.cedarschema` and `.cedar` documents purely as an HTTP preview for review, testing in the Playground Sandbox, and CI/CD submission.
:::

## Two Authoring Modes

### 1. Stateless Custom Namespace (`POST /api/v1/playground/generate`)
No pre-registered application required — ideal for prototyping brand-new domains in the **Developer Policy Playground** (`Plain-English to Cedar` tab → **New Custom Namespace**):

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
var resp = await http.PostAsJsonAsync("/api/v1/playground/generate", new
{
    @namespace = "DocVaultApp",
    description = "Users in roles 'Viewer', 'Editor', and 'ComplianceAdmin' belong to an organization and have departmentId and region. Documents live inside folders and have departmentId, region, status, and legalHold. Viewers can 'View' Published documents. Editors can 'Edit' and 'Upload'. Nobody can Edit or Delete when legalHold is true."
});
resp.EnsureSuccessStatusCode();
Console.WriteLine(await resp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

resp = requests.post(
    "http://localhost:8080/api/v1/playground/generate",
    json={
        "namespace": "DocVaultApp",
        "description": (
            "Users in roles 'Viewer', 'Editor', and 'ComplianceAdmin' belong to an organization "
            "and have departmentId and region. Documents live inside folders and have departmentId, "
            "region, status, and legalHold. Viewers can 'View' Published documents. Editors can 'Edit' "
            "and 'Upload'. Nobody can Edit or Delete when legalHold is true."
        ),
    },
    timeout=10,
)
resp.raise_for_status()
draft = resp.json()
print("Schema:\n", draft["generatedSchema"])
print("Policies:\n", draft["generatedPolicies"])
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const resp = await fetch("http://localhost:8080/api/v1/playground/generate", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    namespace: "DocVaultApp",
    description:
      "Users in roles 'Viewer', 'Editor', and 'ComplianceAdmin' belong to an organization and have departmentId and region. Documents live inside folders and have departmentId, region, status, and legalHold. Viewers can 'View' Published documents. Editors can 'Edit' and 'Upload'. Nobody can Edit or Delete when legalHold is true.",
  }),
});
if (!resp.ok) throw new Error(await resp.text());
const draft = await resp.json();
console.log(draft.generatedSchema, "\n---\n", draft.generatedPolicies);
```

  </TabItem>
</Tabs>

### 2. Registered Application (`POST /api/v1/apps/{appId}/policies/generate`)
Grounded in an existing application's namespace (and optionally its active schema when `useExistingSchema: true`):

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/policies/generate \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{
    "description": "Users in roles '\''Viewer'\'', '\''Editor'\'', and '\''ComplianceOfficer'\'' have a departmentId attribute. Assets live inside folders and have departmentId, status ('\''Published'\'' or '\''Draft'\''), and legalHold. Viewers can '\''View'\'' and '\''Download'\'' Published assets in their department. Editors can '\''View'\'', '\''Upload'\'', and '\''Edit'\'' assets in their department. Nobody can Edit or Delete when legalHold is true.",
    "useExistingSchema": false,
    "allowSchemaExtensions": true
  }'
```

## Split Preview & One-Click Sandbox Handoff
In the **Developer Policy Playground** (`apps/policy-playground` → **Plain-English to Cedar**):
* View **Generated Cedar Schema (`.cedarschema`)** and **Generated Cedar Policies (`.cedar`)** together in **Split (Schema + Policies)** mode alongside the synthesis summary.
* Click **Open Schema + Policies in Sandbox** to load the generated namespace, schema, and policies directly into the Decision Tree Sandbox with **Strict Schema** validation enabled.

![Developer Policy Playground — Plain-English to Cedar Schema & Policies Split Preview](/img/playground-nl-to-cedar.png)

## How Compiler-in-the-Loop Verification Works
1. Extracts domain structure — resource types (`Document`, `Invoice`, `Project`, `Device`, `Record`, `Asset`), hierarchy containers (`Organization`, `Workspace`, `Folder`), roles, actions, and attributes (`departmentId`, `region`, `clearanceLevel`, `classification`, `tenantId`, `status`, `legalHold`, `isArchived`, `owner`).
2. Calls the configured `Microsoft.Extensions.AI` `IChatClient` (`OpenAI`, `AzureOpenAI`, or `GoogleGemini`), or automatically uses the built-in **Deterministic Cedar Synthesizer** when running offline without external LLM API keys.
3. Compiles and type-checks both the generated `.cedarschema` and `.cedar` policies strictly through `MonoCloud.Cedar` (`Schema.Parse` + `PolicySet.ParsePolicies` + `Validate`). Any compiler error is fed back into the repair loop (up to 3 iterations) before returning `compilerValidated: true`.
