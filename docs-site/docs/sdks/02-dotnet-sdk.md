---
id: dotnet
title: ".NET 10 SDK Guide"
sidebar_label: ".NET (C#)"
slug: /sdks/dotnet
---

# .NET 10 SDK (`Sentinel.Authz.Sdk`)

Source location: [`sdks/dotnet/Sentinel.Authz.Sdk`](https://github.com/narioinc/sentinel-v2/tree/main/sdks/dotnet/Sentinel.Authz.Sdk)

## 1. Install & Initialize (HTTP ↔ gRPC in 1 Line)

Add the project reference (or NuGet package `Sentinel.Authz.Sdk`) and register `ISentinelClient` in ASP.NET Core DI using a scoped **App API Key**:

```csharp
using Sentinel.Authz.Sdk;

builder.Services.AddSentinelClient(opts =>
{
    opts.Endpoint = "http://sentinel-pdp:8080";
    opts.GrpcEndpoint = "http://sentinel-pdp:8081";
    opts.Transport = SentinelTransport.Grpc; // Switch to SentinelTransport.Http with zero code changes
    opts.DefaultAppId = "app_global_corp_hierarchy";
    opts.ApiKey = builder.Configuration["Sentinel:ApiKey"]; // snt_live_...
    opts.Timeout = TimeSpan.FromSeconds(5);
});
```

## 2. Enforce Access with `CanAsync` & `CanBatchAsync`

```csharp
using Platform.Authz.Contracts.Dtos;

app.MapGet("/documents/{docId}", async (string docId, ClaimsPrincipal user, ISentinelClient sentinel, CancellationToken ct) =>
{
    var check = await sentinel.Authz.CanAsync(new CanRequest(
        Principal: new PrincipalCheckInputDto("User", user.Identity!.Name!),
        Action: "View",
        Resource: new ResourceCheckInputDto("Document", docId),
        Context: new Dictionary<string, object?> { ["riskScore"] = 10 }), ct: ct);

    if (!check.Allowed)
        return Results.Forbid();

    return Results.Ok(new { docId, policyVersion = check.PolicyVersion });
});
```

Batch-check a list of documents in a single round-trip:

```csharp
var batch = await sentinel.Authz.CanBatchAsync(new CanBatchRequest(
    Principal: new PrincipalCheckInputDto("User", "vp_marcus"),
    Items: [
        new CanBatchItemDto("row-1", "View", new ResourceCheckInputDto("Document", "doc_emea_q4_plan")),
        new CanBatchItemDto("row-2", "Edit", new ResourceCheckInputDto("Document", "doc_eu_platform_spec")),
        new CanBatchItemDto("row-3", "View", new ResourceCheckInputDto("Document", "doc_global_strategy"))
    ]));
```

## 3. UI Action Discovery with `PermissionsAsync`

```csharp
var perms = await sentinel.Authz.PermissionsAsync(new PermissionsRequest(
    Principal: new PrincipalCheckInputDto("User", "dir_priya"),
    Resource: new ResourceCheckInputDto("Document", "doc_emea_eng_arch")));

// Render enabled/disabled buttons in your UI
var canEdit = perms.Permissions.Contains("Edit");
var canApprove = perms.Permissions.Contains("ApproveBudget");
```

## 4. Multi-Tenant `tenantId` & N:1 Policy Profiles

```csharp
await sentinel.Policies.CreateAsync(new CreateAppPolicyRequest("enterprise-strict", "Enterprise Strict", "Read-only compliance profile"));
await sentinel.Tenants.RegisterAsync(new RegisterAppTenantRequest("tenant-acme", "Acme Corp", "enterprise-strict"));

var res = await sentinel.Authz.CanAsync(new CanRequest(
    Principal: new PrincipalCheckInputDto("User", "alice"),
    Action: "Edit",
    Resource: new ResourceCheckInputDto("Document", "doc-1"),
    TenantId: "tenant-acme"));
```

## 5. Hierarchical Organization Entity Sync

```csharp
await sentinel.Entities.SyncAsync(new SyncEntitiesRequest(
    Entities: [
        new EntityInputDto("OrgUnit", "corp_global", [], new Dictionary<string, object?> { ["level"] = 0 }),
        new EntityInputDto("OrgUnit", "region_emea", [new EntityRefDto("OrgUnit", "corp_global")], new Dictionary<string, object?> { ["level"] = 1 }),
        new EntityInputDto("Document", "doc_eu_spec", [new EntityRefDto("OrgUnit", "region_emea")], new Dictionary<string, object?> { ["classification"] = 2 })
    ],
    TenantId: "_app")); // Shared app-wide hierarchy
```

## 6. Temporary JIT Roles & M2M Service Principals

```csharp
var grant = await sentinel.Roles.GrantTemporaryAsync(
    "User", "eng_lucas",
    new GrantTemporaryRoleRequest("EmergencyReleaseApprover", DurationMinutes: 30, Reason: "INC-4821 hotfix"));

await sentinel.Roles.RevokeGrantAsync("User", "eng_lucas", grant.GrantId);
```

## 7. Policy Publishing, Rollback, Explain & Key Policy Updates

```csharp
// Publish & activate a new policy version (requires policies:write & policies:activate on API key)
var pub = await sentinel.Policies.PublishBundleAsync(new PublishPolicyBundleRequest(schema, policies, "v2 rollout", ActivateImmediately: true));

// Debug a Deny decision with full AST trace
var explain = await sentinel.Authz.ExplainAsync(new ExplainRequest(
    new PrincipalCheckInputDto("User", "eng_lucas"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy")));

// Query Audit Trail
var audit = await sentinel.Audit.QueryAppAsync(outcome: "Deny", limit: 50);

// Update an API key's fine-grained policy live without rotating the secret
await sentinel.ApiKeys.UpdatePolicyAsync("k_abc123", new UpdateAppKeyPolicyRequest(
    new AppKeyPolicyDto([
        new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"]),
        new AppKeyPolicyStatementDto("Deny", ["keys", "tenants"], ["*"])
    ])));
```
