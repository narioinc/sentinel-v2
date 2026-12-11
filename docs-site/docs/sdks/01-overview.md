---
id: overview
title: "SDKs Overview (HTTP & gRPC Parity)"
sidebar_label: "Overview & Unified API"
slug: /sdks/overview
---

# Sentinel v2 Client SDKs

:::tip Included in Sentinel OSS
All Sentinel client SDKs (**.NET**, **HotChocolate**, **Java**, **Node.js / GraphQL**, **Python**, and **Rust**) are 100% **Sentinel Open Source Edition**.
:::

Sentinel v2 ships **5 first-class client SDKs** — **.NET**, **Java**, **Node.js / TypeScript**, **Python**, and **Rust** — with **100% consistent sub-client naming**, **1:1 HTTP ↔ gRPC parity across all 34 operations**, and **Scoped App API Key (`X-Api-Key`)** authentication enforced by fine-grained Sentinel resource/action policies.

## 1. Unified Cross-Language API Surface

Switch between **HTTP REST (`:8080`)** and **gRPC HTTP/2 (`:8081`)** by changing **one configuration line** (`transport`). Every SDK exposes the exact same 9 sub-clients:

| Sub-Client | .NET (`PascalCase`) | Java / Node.js (`camelCase`) | Python / Rust (`snake_case`) |
| --- | --- | --- | --- |
| **Data Plane** | `client.Authz.CanAsync(...)` | `client.authz().can(...)` / `client.authz.can(...)` | `client.authz.can(...)` |
| **Batch Check** | `client.Authz.CanBatchAsync(...)` | `client.authz.canBatch(...)` | `client.authz.can_batch(...)` |
| **UI Permissions** | `client.Authz.PermissionsAsync(...)` | `client.authz.permissions(...)` | `client.authz.permissions(...)` |
| **Explain / AST** | `client.Authz.ExplainAsync(...)` | `client.authz.explain(...)` | `client.authz.explain(...)` |
| **Policies** | `client.Policies.PublishBundleAsync(...)` | `client.policies.publishBundle(...)` | `client.policies.publish_bundle(...)` |
| **Tenants** | `client.Tenants.AssignPolicyAsync(...)` | `client.tenants.assignPolicy(...)` | `client.tenants.assign_policy(...)` |
| **Entities / M2M** | `client.Entities.SyncAsync(...)` | `client.entities.sync(...)` | `client.entities.sync(...)` |
| **JIT Roles** | `client.Roles.GrantTemporaryAsync(...)` | `client.roles.grantTemporary(...)` | `client.roles.grant_temporary(...)` |
| **Audit Trail** | `client.Audit.QueryAppAsync(...)` | `client.audit.queryApp(...)` | `client.audit.query_app(...)` |
| **App API Keys** | `client.ApiKeys.CreateAsync(...)` | `client.apiKeys.create(...)` | `client.api_keys.create(...)` |
| **Platform Admin** | `client.Admin.GetSystemHealthAsync(...)` | `client.admin.getSystemHealth(...)` | `client.admin.get_system_health(...)` |
| **Playground** | `client.Playground.EvaluateAsync(...)` | `client.playground.evaluate(...)` | `client.playground.evaluate(...)` |

## 2. Authentication with Scoped App API Keys (`X-Api-Key`)

Every registered application can create one or more **App API Keys** (`snt_live_<app>.<keyId>.<secret>`) in the **Admin Portal → App API Keys** tab (or via `POST /api/v1/apps/{appId}/api-keys`):

- **Show-Once Secret**: The plaintext key is shown **only once** at creation time. Sentinel stores only a **SHA-256 hash** via the pluggable `ISecretStorageProvider` (`WriteAsync`/`ReadAsync`/`DeleteAsync`/`ListAsync`).
- **Configurable Lifetime**: App admins choose the key TTL (`5 minutes` up to `365 days`).
- **Fine-Grained Key Policies**: Every key carries an explicit **Allow/Deny policy** controlling which Sentinel service resources (`authorize`, `policies`, `policies/{policyId}`, `tenants`, `entities`, `roles`, `audit`, `keys`, `*`) and actions (`check`, `explain`, `read`, `write`, `delete`, `activate`, `generate`, `*`) the SDK is permitted to execute.
  - **Explicit `Deny` overrides `Allow`; default is `Deny` (fail-closed).**
  - Policies can be updated live (`PUT /api/v1/apps/{appId}/api-keys/{keyId}/policy`) without rotating the secret.
- **Identical on HTTP & gRPC**: SDKs automatically transmit `X-Api-Key` (HTTP header) or `x-api-key` (gRPC HTTP/2 metadata).

## 3. Pluggable Secret Storage (`ISecretStorageProvider`)

By default, Sentinel stores hashed key envelopes in its built-in PostgreSQL table (`app_secret_envelopes`). To store key envelopes in **HashiCorp Vault**, **AWS Secrets Manager**, **Azure Key Vault**, or a custom HSM/KMS, implement `ISecretStorageProvider` (`ReadAsync`, `WriteAsync`, `DeleteAsync`, `ListAsync`) and register it in `Program.cs`:

```csharp
builder.Services.AddSentinelSecretStorage<VaultSecretStorageProvider>();
```

## 4. Standardized Error Mapping (HTTP ↔ gRPC)

| Condition | HTTP Status | gRPC StatusCode | SDK Exception / Error |
| --- | --- | --- | --- |
| Invalid payload / Cedar syntax | `400` / `422` | `INVALID_ARGUMENT` | `SentinelValidationException` / `Error` |
| Missing / expired / revoked API key | `401` | `UNAUTHENTICATED` | `SentinelUnauthorizedException` / `Error` |
| Denied by key policy or cross-app | `403` | `PERMISSION_DENIED` | `SentinelForbiddenException` / `Error` |
| Unknown app / version / key | `404` | `NOT_FOUND` | `SentinelNotFoundException` / `Error` |

## 5. Choose Your Language Guide

- [.NET 10 SDK (`Sentinel.Authz.Sdk`)](/sdks/dotnet)
- [Java 21 SDK (`io.sentinel.authz:sentinel-sdk`)](/sdks/java)
- [Node.js / TypeScript SDK (`@sentinel-authz/sdk`)](/sdks/nodejs)
- [Python 3.11+ SDK (`sentinel-authz-sdk`)](/sdks/python)
- [Rust SDK (`sentinel-authz-sdk`)](/sdks/rust)

---

## Structured Logging & Opt-In OpenTelemetry (All 5 SDKs)

Every Sentinel SDK emits purposeful, secret-free logs across four standardized levels so engineering and SRE teams can root-cause connectivity, latency, or policy issues quickly:

| Log Level | Defined Operational Purpose |
| --- | --- |
| **`INFO`** | Client lifecycle initialization: selected transport (`http`/`grpc`), target endpoint, `defaultAppId`, timeout, and whether OpenTelemetry tracing is enabled (API keys and bearer tokens are **never** logged). |
| **`WARN`** | Actionable anomalies: HTTP `401`/`403`/`404`/`422` or gRPC `Unauthenticated`/`PermissionDenied`/`InvalidArgument` rejections, and slow requests exceeding `slowRequestThreshold` (default `250 ms`). |
| **`ERROR`** | Unrecoverable failures: HTTP `5xx`, gRPC `Unavailable`/`DeadlineExceeded`, network/DNS timeouts, or JSON deserialization errors. |
| **`TRACE`** | Fine-grained per-call diagnostics: outgoing operation name, transport, target path/service, W3C `traceparent`, and per-call round-trip `durationMs`. |

### Enabling Optional OpenTelemetry Tracing

OpenTelemetry instrumentation is **disabled by default (`false`)** with zero runtime overhead and no forced OTel dependency bloat. When your wrapper application has OpenTelemetry enabled, opt in per SDK:

| SDK | Logging Integration | Enable OpenTelemetry |
| --- | --- | --- |
| **.NET** | `ILogger<SentinelClient>` (auto-wired via `AddSentinelClient`) | `options.EnableOpenTelemetry = true;` + `.AddSource("Sentinel.Authz.Sdk")` on your `TracerProvider` (automatically injects W3C `traceparent`). |
| **Node.js / TS** | `options.logger` or built-in console logger (`options.logLevel: "trace"`) | `enableOpenTelemetry: true` (auto-discovers `@opentelemetry/api` if installed, or pass `otelTracer`). |
| **Python** | Standard `logging.getLogger("sentinel_authz")` (registers `TRACE = 5`) | `enable_opentelemetry=True` (lazily hooks `opentelemetry.trace` + `propagate.inject` when installed). |
| **Java 21** | JDK `System.Logger` (`io.sentinel.authz.sdk`, bridges to SLF4J/Logback/Log4j2) | `.enableOpenTelemetry(true).spanStarter(...)` (links into your wrapper app's OpenTelemetry `Tracer` and injects `traceparent`). |
| **Rust** | Standard `tracing` macros (`info!`, `warn!`, `error!`, `trace!`) | `enable_opentelemetry: true` (emits `sentinel.sdk.*` spans exported automatically when your app installs `tracing-opentelemetry`). |
