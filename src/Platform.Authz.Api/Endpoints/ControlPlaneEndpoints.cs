using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

public static class ControlPlaneEndpoints
{
    public static IEndpointRouteBuilder MapControlPlaneEndpoints(this IEndpointRouteBuilder app)
    {
        // 1. Platform Administrator Global Application Registry
        var adminGroup = app.MapGroup("/api/v1/admin/apps")
            .RequireAuthorization("PlatformAdminOnly");

        adminGroup.MapGet("/", async (PolicyLifecycleService lifecycle, CancellationToken ct) =>
            Results.Ok(await lifecycle.ListAppsWithSummaryAsync(ct)))
            .WithName("ListAllRegisteredApps");

        adminGroup.MapPost("/", async (RegisterAppRequest req, PolicyLifecycleService lifecycle, CancellationToken ct) =>
        {
            var created = await lifecycle.RegisterAppAsync(req, ct);
            return Results.Created($"/api/v1/admin/apps/{created.AppId}", created);
        }).WithName("RegisterApplication");

        // Cross-Application Unified Audit Trail & System Health Dashboard (Platform Admin Only)
        var adminObsGroup = app.MapGroup("/api/v1/admin")
            .RequireAuthorization("PlatformAdminOnly");

        adminObsGroup.MapGet("/audit-trail", async (
            string? appId,
            string? category,
            string? outcome,
            string? search,
            int? limit,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.QueryAuditTrailAsync(appId, category, outcome, search, limit ?? 200, ct)))
            .WithName("QueryGlobalAuditTrail");

        adminObsGroup.MapGet("/health/components", async (
            Platform.Authz.Infrastructure.Health.SystemHealthService healthService,
            CancellationToken ct) =>
            Results.Ok(await healthService.CollectHealthAsync(ct)))
            .WithName("GetSystemHealthDashboard");

        // 2. Per-Application Policy Versioning, Rollback & AI Authoring
        var appGroup = app.MapGroup("/api/v1/apps/{appId}")
            .RequireAuthorization()
            .AddEndpointFilter(new AppScopeEndpointFilter(app.ServiceProvider.GetRequiredService<IAuthzStore>(), allowRegisteredM2mCallers: false));

        appGroup.MapPost("/policy-bundles", async (
            string appId,
            PublishPolicyBundleRequest req,
            ClaimsPrincipal user,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-developer";
            var res = await lifecycle.PublishBundleAsync(appId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/policy-bundles/versions/{res.AssignedVersion}", res);
        }).WithName("PublishPolicyBundle");

        appGroup.MapGet("/policy-bundles/versions", async (
            string appId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListVersionsAsync(appId, ct)))
            .WithName("ListPolicyVersions");

        appGroup.MapGet("/policy-bundles/versions/{version:long}", async (
            string appId,
            long version,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.GetVersionDetailAsync(appId, version, ct)))
            .WithName("GetPolicyVersionDetail");

        appGroup.MapPost("/policy-bundles/versions/{version:long}/activate", async (
            string appId,
            long version,
            ActivateVersionRequest req,
            ClaimsPrincipal user,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "platform-admin";
            var res = await lifecycle.ActivateExistingVersionAsync(appId, version, req, actor, ct);
            return Results.Ok(res);
        })
        .RequireAuthorization("PlatformAdminOnly")
        .WithName("ActivateOrRollbackPolicyVersion");

        appGroup.MapGet("/policy-bundles/activations", async (
            string appId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListActivationHistoryAsync(appId, ct)))
            .WithName("ListPolicyActivationHistory");

        appGroup.MapGet("/audit-trail", async (
            string appId,
            string? category,
            string? outcome,
            string? search,
            int? limit,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.QueryAuditTrailAsync(appId, category, outcome, search, limit ?? 200, ct)))
            .WithName("QueryAppAuditTrail");

        // 3. Stateless Plain-English to Cedar Policy Generator (Never persists or activates!)
        appGroup.MapPost("/policies/generate", async (
            string appId,
            GenerateCedarRequest req,
            INaturalLanguageCedarGenerator generator,
            CancellationToken ct) =>
            Results.Ok(await generator.GenerateAsync(appId, req, ct)))
            .WithName("GenerateCedarPolicyFromPlainEnglish");

        // 4. PIP Entities, Non-User ServicePrincipals / M2M Clients & Temporary JIT Roles
        appGroup.MapPut("/entities", async (
            string appId,
            SyncEntitiesRequest req,
            PrincipalManagementService principals,
            CancellationToken ct) =>
            Results.Ok(await principals.SyncEntitiesAsync(appId, req, ct)))
            .WithName("SyncEntities");

        appGroup.MapGet("/entities", async (
            string appId,
            string? entityType,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.ListEntitiesAsync(appId, entityType, ct)))
            .WithName("ListAppEntities");

        appGroup.MapPost("/service-principals", async (
            string appId,
            RegisterServicePrincipalRequest req,
            ClaimsPrincipal user,
            PrincipalManagementService principals,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-admin";
            var res = await principals.RegisterServicePrincipalAsync(appId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/service-principals/{res.PrincipalId}", res);
        }).WithName("RegisterServiceOrM2mPrincipal");

        appGroup.MapGet("/m2m-clients", async (
            string appId,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.ListM2mClientsAsync(appId, ct)))
            .WithName("ListM2mClients");

        appGroup.MapGet("/role-grants", async (
            string appId,
            PrincipalManagementService principals,
            CancellationToken ct) =>
            Results.Ok(await principals.ListAppRoleGrantsAsync(appId, ct)))
            .WithName("ListAppRoleGrants");

        appGroup.MapPost("/principals/{principalType}/{principalId}/roles", async (
            string appId,
            string principalType,
            string principalId,
            GrantRoleRequest req,
            ClaimsPrincipal user,
            PrincipalManagementService principals,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-admin";
            var res = await principals.GrantPermanentRoleAsync(appId, principalType, principalId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/role-grants/{res.GrantId}", res);
        }).WithName("GrantPermanentRole");

        appGroup.MapPost("/principals/{principalType}/{principalId}/temporary-roles", async (
            string appId,
            string principalType,
            string principalId,
            GrantTemporaryRoleRequest req,
            ClaimsPrincipal user,
            PrincipalManagementService principals,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-admin";
            var res = await principals.GrantTemporaryRoleAsync(appId, principalType, principalId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/role-grants/{res.GrantId}", res);
        }).WithName("GrantTemporaryRole");

        appGroup.MapDelete("/principals/{principalType}/{principalId}/role-grants/{grantId}", async (
            string appId,
            string principalType,
            string principalId,
            string grantId,
            PrincipalManagementService principals,
            CancellationToken ct) =>
        {
            var revoked = await principals.RevokeRoleGrantAsync(appId, principalType, principalId, grantId, ct);
            return revoked ? Results.NoContent() : Results.NotFound();
        }).WithName("RevokeRoleGrant");

        return app;
    }
}
