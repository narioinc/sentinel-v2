---
id: integrating-can-and-permissions
title: 3. Integrating /can, /permissions & gRPC
---

# Integrating `/can`, `/permissions`, & Internal gRPC

## 1. Point Validation: `POST /api/v1/apps/{appId}/authorize/can`
Use `/can` inside API controllers, middleware, or command handlers before executing an operation on an asset.

### .NET HttpClient Integration Example
```csharp
public sealed class SentinelAuthzClient(HttpClient http, string appId)
{
    public async Task EnsureAuthorizedAsync(
        string userId,
        string action,
        string assetId,
        IReadOnlyDictionary<string, object?>? context = null,
        CancellationToken ct = default)
    {
        var response = await http.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/authorize/can",
            new
            {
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

    private sealed record CanDecisionDto(bool Allowed, long PolicyVersion, string[] DeterminingPolicies);
}
```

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
* **Internal gRPC (`platform.authz.v1.InternalAuthz`)**: Platform Asset Management pods connect via `dns:///authz-pdp-grpc-headless:8081` using `Grpc.Net.Client` client-side round-robin load balancing for ultra-low-overhead Protobuf checks (`CheckCan` and `CheckCanBatch`).
