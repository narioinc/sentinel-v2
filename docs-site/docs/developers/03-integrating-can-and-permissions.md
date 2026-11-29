---
id: integrating-can-and-permissions
title: 3. Integrating /can, /permissions & gRPC
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Integrating `/can`, `/permissions`, & Internal gRPC

## 1. Point Validation: `POST /api/v1/apps/{appId}/authorize/can`
Use `/can` inside API controllers, middleware, or command handlers before executing an operation on an asset.

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
public sealed class SentinelAuthzClient(HttpClient http, string appId)
{
    public async Task EnsureAuthorizedAsync(
        string userId,
        string action,
        string assetId,
        string? tenantId = null,
        IReadOnlyDictionary<string, object?>? context = null,
        CancellationToken ct = default)
    {
        var response = await http.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/authorize/can",
            new
            {
                tenantId,
                principal = new { type = "User", id = userId },
                action,
                resource = new { type = "Asset", id = assetId },
                context
            }, ct);

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<CanDecisionDto>(cancellationToken: ct);
        if (body is not { Allowed: true })
            throw new UnauthorizedAccessException($"User '{userId}' cannot '{action}' Asset '{assetId}'.");
    }

    private sealed record CanDecisionDto(bool Allowed, string PolicyId, long PolicyVersion, string[] DeterminingPolicies);
}
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

class SentinelAuthzClient:
    def __init__(self, base_url: str, app_id: str):
        self.base_url = base_url.rstrip("/")
        self.app_id = app_id

    def ensure_authorized(
        self,
        user_id: str,
        action: str,
        asset_id: str,
        tenant_id: str | None = None,
        context: dict | None = None,
    ) -> dict:
        resp = requests.post(
            f"{self.base_url}/api/v1/apps/{self.app_id}/authorize/can",
            headers={"Content-Type": "application/json", "X-App-Id": self.app_id},
            json={
                "tenantId": tenant_id,
                "principal": {"type": "User", "id": user_id},
                "action": action,
                "resource": {"type": "Asset", "id": asset_id},
                "context": context,
            },
            timeout=3,
        )
        resp.raise_for_status()
        decision = resp.json()
        if not decision.get("allowed"):
            raise PermissionError(f"User '{user_id}' cannot '{action}' Asset '{asset_id}'.")
        return decision
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
export class SentinelAuthzClient {
  constructor(private readonly baseUrl: string, private readonly appId: string) {}

  async ensureAuthorized(
    userId: string,
    action: string,
    assetId: string,
    tenantId?: string,
    context?: Record<string, unknown>
  ) {
    const resp = await fetch(`${this.baseUrl}/api/v1/apps/${this.appId}/authorize/can`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-App-Id": this.appId },
      body: JSON.stringify({
        tenantId,
        principal: { type: "User", id: userId },
        action,
        resource: { type: "Asset", id: assetId },
        context,
      }),
    });

    if (!resp.ok) throw new Error(`Authz API error: ${resp.status}`);
    const decision = (await resp.json()) as { allowed: boolean; policyId: string; policyVersion: number };
    if (!decision.allowed) {
      throw new Error(`Forbidden: User '${userId}' cannot '${action}' Asset '${assetId}'.`);
    }
    return decision;
  }
}
```

  </TabItem>
</Tabs>

## 2. UI Action Discovery: `POST /api/v1/apps/{appId}/authorize/permissions`
When rendering an Asset Detail screen in your application frontend, call `/permissions` to retrieve **all permitted actions** a user holds on that resource in a **single sub-millisecond evaluation** (along with optional `denied` reasons to display disabled-button tooltips):

```json
{
  "principal": { "type": "User", "id": "alice" },
  "resource": { "type": "Asset", "id": "hero-banner-q4", "attributes": { "isArchived": true } },
  "includeDeniedDiagnostics": true
}
```

**Response:**
```json
{
  "principal": "BrandDamApp::User::\"alice\"",
  "resource": "BrandDamApp::Asset::\"hero-banner-q4\"",
  "policyVersion": 2,
  "permissions": ["View", "Download"],
  "denied": {
    "EditMetadata": {
      "reason": "ExplicitForbid",
      "determiningPolicies": ["forbid-archived-mutations"]
    },
    "Delete": {
      "reason": "ExplicitForbid",
      "determiningPolicies": ["forbid-archived-mutations"]
    }
  },
  "evaluationDurationMs": 0.51
}
```

## 3. Batch Filtering & High-Throughput Internal gRPC
* **REST Batch (`POST /api/v1/apps/{appId}/authorize/can-batch`)**: Evaluates 50–100 candidate assets on a search page in a single HTTP request.
* **Internal gRPC (`platform.authz.v1.InternalAuthz`)**: External applications and PaaS services connect via `dns:///authz-pdp-grpc-headless:8081` using `Grpc.Net.Client` client-side round-robin load balancing for ultra-low-overhead Protobuf checks (`CheckCan` and `CheckCanBatch`).

## 4. Interactive REST Swagger UI & gRPC Documentation / Reflection

Both REST and gRPC contracts expose built-in interactive discovery endpoints (enabled by default; disable in locked-down environments with `Docs__Enabled=false`):

| Protocol | Endpoint | Description |
| --- | --- | --- |
| **REST (Swagger UI)** | `GET /swagger` | Interactive Swagger UI backed by `.NET 10` OpenAPI |
| **REST (OpenAPI JSON)** | `GET /openapi/v1.json` | Machine-readable OpenAPI v3 specification |
| **gRPC (Browser Reference)** | `GET /grpc-docs` | Interactive HTML reference for `platform.authz.v1.InternalAuthz` with `grpcurl` examples and embedded `authz.proto` |
| **gRPC (Proto Download)** | `GET /grpc-docs/authz.proto` | Raw `proto3` contract for codegen (`protoc` / `Grpc.Tools`) |
| **gRPC (JSON Metadata)** | `GET /grpc-docs/schema.json` | Structured JSON metadata of exposed gRPC methods & ports |
| **gRPC Server Reflection** | `grpc://host:8081` | Standard gRPC Server Reflection (`Grpc.AspNetCore.Server.Reflection`) for `grpcurl`, Postman, and Evans |

### Discovering & Calling gRPC Live with `grpcurl`
```bash
# List exposed gRPC services via Server Reflection
grpcurl -plaintext localhost:8081 list

# Inspect RPC methods and message schemas
grpcurl -plaintext localhost:8081 describe platform.authz.v1.InternalAuthz

# Invoke CheckCan
grpcurl -plaintext -d '{
  "app_id": "app_brand_dam",
  "principal": { "type": "User", "id": "alice" },
  "action": "View",
  "resource": { "type": "Asset", "id": "hero-banner-q4" }
}' localhost:8081 platform.authz.v1.InternalAuthz/CheckCan
```
