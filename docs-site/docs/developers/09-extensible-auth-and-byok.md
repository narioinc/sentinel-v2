---
id: extensible-auth-and-byok
title: "9. Extensible AuthN/AuthZ Hooks, BYOK Keys & Pluggable Secret Storage"
sidebar_label: "9. Extensible AuthN/AuthZ & BYOK"
slug: /developers/extensible-auth-and-byok
---

# Extending Sentinel: BYOK API Keys, Custom AuthN/AuthZ Hooks & Pluggable Secret Storage

Out of the box, Sentinel v2 secures SDK-to-service calls using **Sentinel-issued App API Keys** (`snt_live_...`), evaluated against **fine-grained resource/action key policies**, and stored in **PostgreSQL** (`app_secret_envelopes`).

Enterprise teams frequently have existing credential infrastructure — API gateways (Apigee, Kong, AWS API Gateway), HMAC request-signing schemes, mTLS proxies, or external vaults (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault). Sentinel exposes **four clean extension points** so you can adopt any combination without forking the platform:

1. **BYOK (Bring Your Own Key)**: Register externally generated API keys (raw or pre-hashed SHA-256) and enforce Sentinel's fine-grained key policies on them.
2. **Pluggable Authentication (`ISentinelCallAuthenticator`)**: Replace `X-Api-Key` with HMAC request signatures (`x-request-signature`), custom gateway headers, mTLS certificates, or external token introspection.
3. **Pluggable Authorization (`ISentinelCallAuthorizer`)**: Replace or augment Sentinel's `AppKeyPolicyEvaluator` with your own enterprise entitlement / scope engine (enforced identically on HTTP & gRPC).
4. **Pluggable Secret Storage (`ISecretStorageProvider`)**: Persist key envelopes in HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, or any custom KMS using 4 simple primitives (`WriteAsync`, `ReadAsync`, `DeleteAsync`, `ListAsync`).

---

## 1. End-to-End Request Lifecycle

```mermaid
flowchart LR
    SDK["Client SDK (.NET/Java/Node/Py/Rust)<br/>authHeadersProvider(req)"] -->|"HTTP Headers or gRPC Metadata"| GW["Sentinel API (:8080 HTTP / :8081 gRPC)"]
    GW --> AUTHN["ISentinelCallAuthenticator<br/>(Default: BuiltInApiKeyAuthenticator<br/>Custom: HMAC / Gateway / mTLS)"]
    AUTHN -->|"null (abstain)"| FALLBACK["OIDC Bearer / DevHeaders"]
    AUTHN -->|"Succeeded = false"| E401["401 Unauthorized /<br/>gRPC UNAUTHENTICATED"]
    AUTHN -->|"Succeeded = true<br/>(SentinelAuthnResult + CustomContext)"| AUTHZ["ISentinelCallAuthorizer<br/>(Default: BuiltInAppKeyPolicyAuthorizer<br/>Custom: Enterprise Scope Engine)"]
    AUTHN -.->|"ReadAsync (O(1))"| STORE["ISecretStorageProvider<br/>(Default: Postgres / InMemory<br/>Custom: Vault / AWS / Azure)"]
    AUTHZ -->|"Allowed = false or throws"| E403["403 Forbidden /<br/>gRPC PERMISSION_DENIED"]
    AUTHZ -->|"Allowed = true"| HANDLER["Sentinel Endpoint Handler<br/>(Data Plane / Control Plane)"]
```

---

## 2. Bring Your Own API Key (BYOK — Externally Generated Keys)

Use BYOK when an external system (Apigee, Kong, AWS API Gateway, Auth0, or an internal key broker) issues the API key, but you still want Sentinel to authenticate `X-Api-Key`, enforce expiration/revocation, and authorize every call with Sentinel's fine-grained resource/action key policy.

### How BYOK Works Under the Hood
- Sentinel-issued keys embed `(appId, keyId)` in the prefix (`snt_live_<base64url(appId)>.<keyId>.<secret>`).
- External keys have arbitrary formats, so when you register a BYOK key, Sentinel:
  1. Immediately computes `SHA-256(externalKey)` (or accepts your pre-computed 64-char lowercase hex SHA-256 digest when `isPreHashed: true` so the plaintext key **never even crosses the network** to Sentinel).
  2. Writes the key envelope to `apps/{appId}/api-keys/{keyId}` via `ISecretStorageProvider.WriteAsync`.
  3. Writes an O(1) hash pointer to `apps/_by-hash/{sha256}` so **any** `ISecretStorageProvider` (Postgres, Vault, AWS Secrets Manager) can validate the key in a single `ReadAsync` call without needing secondary database indexes.
  4. Deletes `apps/_by-hash/{sha256}` immediately upon revocation.

### Registering a BYOK Key via REST API
```bash
# Option A: Pass raw external key (Sentinel hashes immediately, never stores plaintext)
curl -X POST http://localhost:8080/api/v1/apps/app_orders/api-keys/external \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "apigee-prod-gateway",
    "externalKeyOrHash": "apigee_prod_9b4f2a7c8d1e30567890abcdef",
    "isPreHashed": false,
    "externalKeyId": "ext_apigee_01",
    "lifetimeMinutes": 43200,
    "policy": {
      "statements": [
        { "effect": "Allow", "resources": ["authorize"], "actions": ["check", "explain"] },
        { "effect": "Allow", "resources": ["policies"], "actions": ["read"] },
        { "effect": "Deny", "resources": ["tenants", "keys"], "actions": ["*"] }
      ]
    }
  }'

# Option B: Zero-plaintext registration (pass pre-computed SHA-256 hex digest)
KEY_HASH=$(printf "%s" "$EXTERNAL_KEY" | sha256sum | awk '{print $1}')
curl -X POST http://localhost:8080/api/v1/apps/app_orders/api-keys/external \
  -H "X-Platform-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"kong-zero-plaintext\",
    \"externalKeyOrHash\": \"${KEY_HASH}\",
    \"isPreHashed\": true,
    \"lifetimeMinutes\": 43200,
    \"scope\": \"AuthorizeOnly\"
  }"
```

### Registering a BYOK Key via Admin Portal UI
1. Open the **Admin Portal** → select your application → click the **App API Keys** tab.
2. Toggle the top-right switch from **Generate** to **Import (BYOK)**.
3. Paste the external key (or check **Value is already a SHA-256 hex hash** and paste the 64-character hex digest), choose the lifetime and fine-grained policy statements, and click **Register External API Key (BYOK)**.

---

## 3. Custom Authentication Hook (`ISentinelCallAuthenticator`)

When you want to replace `X-Api-Key` entirely (for example, using **HMAC-SHA256 request signatures** with replay protection, custom enterprise headers, or external API gateway introspection), implement `ISentinelCallAuthenticator`:

```csharp
public interface ISentinelCallAuthenticator
{
    string SchemeName { get; }
    Task<SentinelAuthnResult?> AuthenticateAsync(SentinelAuthnContext context, CancellationToken ct = default);
}
```

### Return Value Semantics
| Return Value | Sentinel Behavior |
| --- | --- |
| `null` | **Abstain** — Sentinel falls through to OIDC Bearer JWT or DevHeaders (if enabled). |
| `new SentinelAuthnResult(Succeeded: false, FailureReason: "...")` | **Reject** — returns `401 Unauthorized` (HTTP) or `StatusCode.Unauthenticated` (gRPC). |
| `new SentinelAuthnResult(Succeeded: true, ...)` | **Authenticate** — attaches `PrincipalName`, `AppId`, `KeyId`, `Claims`, and your arbitrary `CustomContext` object, which is passed directly into `ISentinelCallAuthorizer`. |

### Complete Example: HMAC-SHA256 Signature Authenticator with Replay Protection

```csharp
using System.Security.Cryptography;
using System.Text;
using Platform.Authz.Domain.Abstractions;

public sealed class HmacSignatureAuthenticator(ISecretStorageProvider secrets, TimeProvider clock)
    : ISentinelCallAuthenticator
{
    public string SchemeName => "EnterpriseHmac";

    public async Task<SentinelAuthnResult?> AuthenticateAsync(
        SentinelAuthnContext context,
        CancellationToken ct = default)
    {
        // 1. Check if this request carries our custom HMAC headers; abstain if not
        if (!context.Headers.TryGetValue("x-key-id", out var keyId) ||
            !context.Headers.TryGetValue("x-timestamp", out var tsRaw) ||
            !context.Headers.TryGetValue("x-request-signature", out var suppliedSig))
        {
            return null;
        }

        // 2. Replay protection: reject requests older than ±5 minutes
        if (!long.TryParse(tsRaw, out var unixSeconds))
            return new SentinelAuthnResult(false, FailureReason: "Malformed x-timestamp header.");

        var skew = Math.Abs((clock.GetUtcNow() - DateTimeOffset.FromUnixTimeSeconds(unixSeconds)).TotalSeconds);
        if (skew > 300)
            return new SentinelAuthnResult(false, FailureReason: "Request timestamp outside allowed 5-minute replay window.");

        // 3. Look up the caller's signing secret & entitlements from your vault/store
        var envelope = await secrets.ReadAsync($"hmac-clients/{keyId}", ct);
        if (envelope is null || envelope.Revoked || envelope.ExpiresAtUtc <= clock.GetUtcNow())
            return new SentinelAuthnResult(false, FailureReason: "Unknown, expired, or revoked signing key.");

        // 4. Compute expected HMAC-SHA256 in constant time
        var canonicalString = $"{keyId}:{tsRaw}:{context.RouteAppId}:{context.Protocol}";
        var expectedSig = Convert.ToHexStringLower(
            HMACSHA256.HashData(
                Encoding.UTF8.GetBytes(envelope.SecretHash), // your signing key material
                Encoding.UTF8.GetBytes(canonicalString)));

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(suppliedSig.Trim().ToLowerInvariant()),
                Encoding.ASCII.GetBytes(expectedSig)))
        {
            return new SentinelAuthnResult(false, FailureReason: "Invalid x-request-signature.");
        }

        // 5. Return authenticated identity + arbitrary CustomContext for your ISentinelCallAuthorizer
        var allowedScopes = envelope.Metadata
            .GetValueOrDefault("scopes", "authorize:check")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return new SentinelAuthnResult(
            Succeeded: true,
            PrincipalName: $"hmac:{keyId}",
            AppId: envelope.Metadata.GetValueOrDefault("appId"),
            KeyId: keyId,
            CustomContext: allowedScopes);
    }
}
```

---

## 4. Custom Authorization Hook (`ISentinelCallAuthorizer`)

Every Sentinel HTTP and gRPC endpoint declares a canonical `(AppId, Resource, Action)` permission requirement. When you register a custom `ISentinelCallAuthorizer`, Sentinel passes your `SentinelAuthnResult` (including your `CustomContext`) alongside the exact target `(AppId, Resource, Action)`:

### Canonical Sentinel `(Resource, Action)` Matrix
| Resource | Sub-Resource Scope | Actions |
| --- | --- | --- |
| `authorize` | — | `check` (`can`, `can-batch`, `permissions`), `explain` |
| `policies` | `policies/{policyId}` | `read`, `write`, `activate`, `generate` |
| `tenants` | `tenants/{tenantId}` | `read`, `write` |
| `entities` | — | `read`, `write` |
| `roles` | — | `read`, `write`, `delete` |
| `audit` | — | `read` |
| `keys` | `keys/{keyId}` | `read`, `write`, `delete` |

### Complete Example: Custom Enterprise Scope Authorizer

```csharp
using Platform.Authz.Domain.Abstractions;

public sealed class EnterpriseScopeAuthorizer : ISentinelCallAuthorizer
{
    public Task<SentinelAuthzResult> AuthorizeAsync(
        SentinelAuthzContext context,
        CancellationToken ct = default)
    {
        // Always enforce app isolation unless caller is a Platform Admin
        if (!context.Caller.IsPlatformAdmin &&
            !string.Equals(context.Caller.AppId, context.AppId, StringComparison.Ordinal))
        {
            return Task.FromResult(new SentinelAuthzResult(
                false,
                $"Caller '{context.Caller.PrincipalName}' is scoped to '{context.Caller.AppId}', not '{context.AppId}'."));
        }

        // Read the CustomContext populated by HmacSignatureAuthenticator
        if (context.Caller.CustomContext is not HashSet<string> scopes)
            return Task.FromResult(new SentinelAuthzResult(false, "No authorization scopes attached to caller."));

        var baseResource = context.Resource.Split('/')[0];
        var required = $"{baseResource}:{context.Action}";

        if (scopes.Contains("*:*") || scopes.Contains($"{baseResource}:*") || scopes.Contains(required))
            return Task.FromResult(new SentinelAuthzResult(true, $"Permitted by enterprise scope '{required}'."));

        return Task.FromResult(new SentinelAuthzResult(false, $"Missing required scope '{required}'."));
    }
}
```

### Registering Your Hooks in `Program.cs`

```csharp
builder.Services.AddAuthzPlatformCore(builder.Configuration);

// 1. Optional: plug in HashiCorp Vault / AWS Secrets Manager / Azure Key Vault
builder.Services.AddSentinelSecretStorage<VaultSecretStorageProvider>();

// 2. Optional: replace built-in X-Api-Key authentication with your custom authenticator
builder.Services.AddSentinelCallAuthenticator<HmacSignatureAuthenticator>();

// 3. Optional: replace built-in AppKeyPolicyEvaluator with your custom authorizer
builder.Services.AddSentinelCallAuthorizer<EnterpriseScopeAuthorizer>();
```

:::caution Fail-Closed Guarantee
If your custom `ISentinelCallAuthorizer` returns `Allowed = false` **or throws an unhandled exception**, Sentinel immediately rejects the request with **`403 Forbidden`** (HTTP) or **`StatusCode.PermissionDenied`** (gRPC). It never falls back to allow.
:::

---

## 5. Pluggable Secret Storage (`ISecretStorageProvider`)

To store hashed API key envelopes (or BYOK keys) in an external secret manager instead of PostgreSQL, implement the 4 primitives in `ISecretStorageProvider`:

```csharp
using System.Text.Json;
using Platform.Authz.Domain.Abstractions;

public sealed class VaultSecretStorageProvider(HttpClient vaultHttp) : ISecretStorageProvider
{
    public string ProviderName => "HashiCorpVault";

    public async Task WriteAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default)
    {
        var resp = await vaultHttp.PostAsJsonAsync($"/v1/secret/data/sentinel/{keyPath}", new { data = envelope }, ct);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<SecretEnvelope?> ReadAsync(string keyPath, CancellationToken ct = default)
    {
        var resp = await vaultHttp.GetAsync($"/v1/secret/data/sentinel/{keyPath}", ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        resp.EnsureSuccessStatusCode();
        var doc = await resp.Content.ReadFromJsonAsync<JsonElement>(ct);
        return doc.GetProperty("data").GetProperty("data").Deserialize<SecretEnvelope>();
    }

    public async Task<bool> DeleteAsync(string keyPath, CancellationToken ct = default)
    {
        var resp = await vaultHttp.DeleteAsync($"/v1/secret/metadata/sentinel/{keyPath}", ct);
        return resp.IsSuccessStatusCode;
    }

    public async Task<IReadOnlyList<SecretEnvelope>> ListAsync(string keyPathPrefix, CancellationToken ct = default)
    {
        // Call Vault LIST /v1/secret/metadata/sentinel/{keyPathPrefix} and hydrate each envelope
        return [];
    }
}
```

---

## 6. Client SDK Integration (`authHeadersProvider`) Across All 5 Languages

Every Sentinel SDK exposes a **request-aware `authHeadersProvider`** callback that receives the outgoing request context (`method`, `path`, `body`, `transport`) so you can inject custom headers, rotating vault tokens, or HMAC signatures on both HTTP and gRPC.

### .NET (`Sentinel.Authz.Sdk`)
```csharp
using System.Security.Cryptography;
using System.Text;
using Sentinel.Authz.Sdk;

using var sentinel = new SentinelClient(new SentinelClientOptions
{
    Endpoint = "https://sentinel.internal:8080",
    Transport = SentinelTransport.Http,
    DefaultAppId = "app_orders",
    AuthHeadersProvider = (req, ct) =>
    {
        var keyId = "ent_key_42";
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var sig = Convert.ToHexStringLower(HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(signingSecret),
            Encoding.UTF8.GetBytes($"{keyId}:{ts}:app_orders:{req.Transport.ToString().ToLowerInvariant()}")));

        IReadOnlyDictionary<string, string> headers = new Dictionary<string, string>
        {
            ["x-key-id"] = keyId,
            ["x-timestamp"] = ts,
            ["x-request-signature"] = sig
        };
        return Task.FromResult(headers);
    }
});
```

### Node.js / TypeScript (`@sentinel-authz/sdk`)
```ts
import crypto from "node:crypto";
import { SentinelClient } from "@sentinel-authz/sdk";

const sentinel = new SentinelClient({
  endpoint: "https://sentinel.internal:8080",
  transport: "grpc",
  defaultAppId: "app_orders",
  authHeadersProvider: (req) => {
    const keyId = "ent_key_42";
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = crypto
      .createHmac("sha256", process.env.SIGNING_SECRET!)
      .update(`${keyId}:${ts}:app_orders:${req.transport}`)
      .digest("hex");
    return {
      "x-key-id": keyId,
      "x-timestamp": ts,
      "x-request-signature": sig
    };
  }
});
```

### Python (`sentinel-authz-sdk`)
```python
import hashlib, hmac, os, time
from sentinel_authz import SentinelClient, SentinelClientOptions, SentinelRequestContext

def sign_headers(req: SentinelRequestContext) -> dict[str, str]:
    key_id = "ent_key_42"
    ts = str(int(time.time()))
    msg = f"{key_id}:{ts}:app_orders:{req.transport.value}".encode()
    sig = hmac.new(os.environ["SIGNING_SECRET"].encode(), msg, hashlib.sha256).hexdigest()
    return {"x-key-id": key_id, "x-timestamp": ts, "x-request-signature": sig}

sentinel = SentinelClient(SentinelClientOptions(
    endpoint="https://sentinel.internal:8080",
    default_app_id="app_orders",
    auth_headers_provider=sign_headers,
))
```

### Java 21 (`io.sentinel.authz:sentinel-sdk`)
```java
var sentinel = SentinelClient.create(
    SentinelClientOptions.builder()
        .endpoint("https://sentinel.internal:8080")
        .defaultAppId("app_orders")
        .authHeadersProvider(req -> Map.of(
            "x-key-id", "ent_key_42",
            "x-timestamp", String.valueOf(Instant.now().getEpochSecond()),
            "x-request-signature", computeHmacSha256(req)
        ))
);
```

### Rust (`sentinel-authz-sdk`)
```rust
use std::{collections::HashMap, sync::Arc};
use sentinel_authz_sdk::{SentinelClient, SentinelClientOptions, Transport};

let sentinel = SentinelClient::new(SentinelClientOptions {
    endpoint: "https://sentinel.internal:8080".into(),
    transport: Transport::Http,
    default_app_id: Some("app_orders".into()),
    auth_headers_provider: Some(Arc::new(|req| {
        let mut h = HashMap::new();
        h.insert("x-key-id".into(), "ent_key_42".into());
        h.insert("x-request-signature".into(), sign_request(req.method, req.path, req.body));
        h
    })),
    ..Default::default()
})?;
```

---

## 7. Production Security & Performance Checklist

- **Always use constant-time equality** (`CryptographicOperations.FixedTimeEquals`) when comparing hashes or HMAC digests inside custom authenticators to prevent timing side-channel attacks.
- **Cache external introspection lookups**: If your `ISentinelCallAuthenticator` calls an external IdP/gateway (Kong/Apigee/Vault), cache positive results in memory for 30–60 seconds keyed by `SHA-256(credential)` so `/authorize/can` stays sub-millisecond.
- **Keep gRPC metadata lowercase**: HTTP/2 / gRPC requires lowercase metadata keys (`x-key-id`, `x-request-signature`). All 5 Sentinel SDKs automatically lowercase custom keys on gRPC calls, and `SentinelAuthnContext.Headers` uses `StringComparer.OrdinalIgnoreCase`.
- **Prefer pre-hashed BYOK (`isPreHashed: true`)** in high-security environments so plaintext external secrets never leave your existing secret manager.
