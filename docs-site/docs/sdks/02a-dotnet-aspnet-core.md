---
id: dotnet-aspnet-core
title: "ASP.NET Core Integration (Line-by-Line Guide)"
sidebar_label: "ASP.NET Core Deep Dive"
slug: /sdks/dotnet/aspnet-core
---

# Integrating Sentinel SDK with ASP.NET Core

This guide walks through a production-ready **ASP.NET Core (.NET 10)** microservice using `Sentinel.Authz.Sdk`, explaining **every line of code** and why it is structured that way.

## 1. Registering `ISentinelClient` in `Program.cs`

```csharp
using Sentinel.Authz.Sdk;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSentinelClient(opts =>
{
    opts.Endpoint = builder.Configuration["Sentinel:Endpoint"]
        ?? throw new InvalidOperationException("Sentinel:Endpoint is required.");
    opts.GrpcEndpoint = builder.Configuration["Sentinel:GrpcEndpoint"];
    opts.Transport = Enum.TryParse<SentinelTransport>(
        builder.Configuration["Sentinel:Transport"], ignoreCase: true, out var mode)
            ? mode
            : SentinelTransport.Grpc;
    opts.DefaultAppId = builder.Configuration["Sentinel:AppId"] ?? "app_global_corp_hierarchy";
    opts.ApiKey = builder.Configuration["Sentinel:ApiKey"]
        ?? throw new InvalidOperationException("Sentinel:ApiKey is required.");
    opts.Timeout = TimeSpan.FromSeconds(5);
});
```

### Line-by-Line Explanation
- **`builder.Services.AddSentinelClient(...)`**: Registers `ISentinelClient` as a **singleton** in the ASP.NET Core DI container. Both `HttpClient` and `GrpcChannel` are designed to be long-lived singletons that pool TCP/HTTP2 connections across thousands of concurrent requests — **never** instantiate a new `SentinelClient` per HTTP request.
- **`opts.Endpoint` & `opts.GrpcEndpoint`**: In Kubernetes, `Endpoint` points to the HTTP service (`http://sentinel-pdp-svc:8080`) and `GrpcEndpoint` points to the headless gRPC service (`http://sentinel-pdp-grpc-headless:8081`).
- **`opts.Transport`**: Reads `"Http"` or `"Grpc"` from `appsettings.json` or environment variables (`Sentinel__Transport=Grpc`). Switching transports requires **zero** changes to your controllers or endpoint filters.
- **`opts.ApiKey`**: Injects your show-once **Scoped App API Key** (`snt_live_...`) from Kubernetes Secrets / Azure Key Vault / environment variables (`Sentinel__ApiKey`). Never hardcode it in `appsettings.json`.
- **`opts.Timeout`**: Enforces a hard upper bound (5s) so a network partition never stalls ASP.NET Core thread-pool workers.

---

## 2. Reusable `IEndpointFilter` Authorization Guard

Instead of duplicating `CanAsync` calls inside every route handler, wrap Sentinel checks in a reusable **ASP.NET Core Endpoint Filter**:

```csharp
using System.Security.Claims;
using Platform.Authz.Contracts.Dtos;
using Sentinel.Authz.Sdk;

public sealed class SentinelAuthorizeFilter(
    string action,
    string resourceType,
    string routeIdParam = "id") : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext ctx,
        EndpointFilterDelegate next)
    {
        var http = ctx.HttpContext;
        var userId = http.User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? http.User.Identity?.Name;
        if (string.IsNullOrWhiteSpace(userId))
            return Results.Unauthorized();

        var resourceId = http.Request.RouteValues[routeIdParam]?.ToString();
        if (string.IsNullOrWhiteSpace(resourceId))
            return Results.BadRequest($"Missing route parameter '{routeIdParam}'.");

        var tenantId = http.Request.Headers["X-Tenant-Id"].FirstOrDefault();
        var sentinel = http.RequestServices.GetRequiredService<ISentinelClient>();

        try
        {
            var decision = await sentinel.Authz.CanAsync(
                new CanRequest(
                    Principal: new PrincipalCheckInputDto("User", userId),
                    Action: action,
                    Resource: new ResourceCheckInputDto(resourceType, resourceId),
                    Context: new Dictionary<string, object?>
                    {
                        ["ip"] = http.Connection.RemoteIpAddress?.ToString(),
                        ["method"] = http.Request.Method
                    },
                    TenantId: tenantId),
                ct: http.RequestAborted);

            if (!decision.Allowed)
            {
                return Results.Problem(
                    title: "Forbidden",
                    detail: $"Principal '{userId}' is not permitted to '{action}' on {resourceType} '{resourceId}'.",
                    statusCode: StatusCodes.Status403Forbidden);
            }

            return await next(ctx);
        }
        catch (SentinelForbiddenException ex)
        {
            // Triggered if THIS service's App API Key policy does not allow 'authorize:check'
            return Results.Problem(title: "Service API Key Misconfigured", detail: ex.Message, statusCode: 500);
        }
        catch (SentinelUnauthorizedException)
        {
            // Triggered if THIS service's App API Key expired or was revoked
            return Results.Problem(title: "Service Auth Key Expired", statusCode: 503);
        }
    }
}
```

### Line-by-Line Explanation
- **`http.User.FindFirstValue(ClaimTypes.NameIdentifier)`**: Extracts the authenticated caller's ID from ASP.NET Core's JWT/cookie middleware — **never** trust a user ID sent in a query string or request body.
- **`http.Request.RouteValues[routeIdParam]`**: Binds the target resource ID directly from the URL route (e.g., `/documents/{docId}` → `docId`).
- **`TenantId: tenantId`**: Passes the caller's sub-tenant ID so Sentinel evaluates the exact policy profile assigned to that tenant (fail-closed if unregistered).
- **`ct: http.RequestAborted`**: Propagates client disconnect cancellations straight through to the HTTP/gRPC call so aborted requests immediately release resources.
- **`catch (SentinelForbiddenException)` vs `!decision.Allowed`**:
  - `!decision.Allowed` means the **end user** is denied by Cedar policy → return `403 Forbidden` to the browser/client.
  - `SentinelForbiddenException` means your **backend's own `X-Api-Key`** lacks permission to call Sentinel → log/alert ops and return `500`/`503` (do not confuse service misconfiguration with user RBAC denial).

---

## 3. Attaching the Guard & Exposing a UI Permissions Endpoint

```csharp
var docs = app.MapGroup("/api/documents").RequireAuthorization();

docs.MapGet("/{docId}", (string docId) => Results.Ok(new { docId, content = "..." }))
    .AddEndpointFilter(new SentinelAuthorizeFilter("View", "Document", "docId"));

docs.MapPut("/{docId}", (string docId) => Results.Ok(new { docId, updated = true }))
    .AddEndpointFilter(new SentinelAuthorizeFilter("Edit", "Document", "docId"));

// Bulk list filtering using CanBatchAsync (single network round-trip)
docs.MapGet("/", async (ClaimsPrincipal user, ISentinelClient sentinel, CancellationToken ct) =>
{
    var candidateIds = new[] { "doc_emea_q4_plan", "doc_eu_platform_spec", "doc_global_strategy" };
    var batch = await sentinel.Authz.CanBatchAsync(new CanBatchRequest(
        Principal: new PrincipalCheckInputDto("User", user.Identity!.Name!),
        Items: candidateIds.Select(id =>
            new CanBatchItemDto(id, "View", new ResourceCheckInputDto("Document", id))).ToList()), ct: ct);

    var visible = batch.Results.Where(r => r.Allowed).Select(r => r.CorrelationId).ToList();
    return Results.Ok(new { visibleDocuments = visible, policyVersion = batch.PolicyVersion });
});

// UI action discovery: tells the frontend which buttons to enable/disable
docs.MapGet("/{docId}/permissions", async (string docId, ClaimsPrincipal user, ISentinelClient sentinel, CancellationToken ct) =>
{
    var perms = await sentinel.Authz.PermissionsAsync(new PermissionsRequest(
        Principal: new PrincipalCheckInputDto("User", user.Identity!.Name!),
        Resource: new ResourceCheckInputDto("Document", docId)), ct: ct);

    return Results.Ok(new { allowedActions = perms.Permissions, denied = perms.Denied });
});
```

### Why This Pattern Works Best in ASP.NET Core
- **Zero N+1 calls on list endpoints**: `CanBatchAsync` checks 50+ rows in one sub-millisecond gRPC/HTTP frame.
- **No duplicated authorization logic in React/Angular**: The `/permissions` endpoint returns the exact Cedar-evaluated actions so UI buttons and API enforcement stay 100% in sync.
