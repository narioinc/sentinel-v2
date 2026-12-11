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
        // 1. Platform Administrator & Org-Scoped Application Registry
        // GET /api/v1/admin/apps returns ONLY apps belonging to the caller's organization
        // (Admins see all apps in their org; Developers see only their assigned apps within their org).
        // Non-session global Platform.Admin callers (e.g., X-Platform-Admin-Key) see all apps.
        app.MapGet("/api/v1/admin/apps", async (HttpContext http, ClaimsPrincipal user, PolicyLifecycleService lifecycle, CancellationToken ct) =>
        {
            if (http.Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto authUser)
            {
                var orgApps = await lifecycle.ListAppsWithSummaryAsync(ct, authUser.OrgId);
                if (user.IsInRole("Platform.Admin"))
                    return Results.Ok(orgApps);

                var allowed = authUser.AssignedAppIds.ToHashSet(StringComparer.Ordinal);
                return Results.Ok(orgApps.Where(a => allowed.Contains(a.AppId)).ToList());
            }

            if (user.IsInRole("Platform.Admin"))
                return Results.Ok(await lifecycle.ListAppsWithSummaryAsync(ct));

            return Results.Forbid();
        })
        .RequireAuthorization()
        .WithName("ListAllRegisteredApps");

        var adminGroup = app.MapGroup("/api/v1/admin/apps")
            .RequireAuthorization("PlatformAdminOnly");

        adminGroup.MapPost("/", async (HttpContext http, RegisterAppRequest req, PolicyLifecycleService lifecycle, CancellationToken ct) =>
        {
            var orgId = (http.Items[UserSessionAuthHandler.UserItemKey] as AuthenticatedUserDto)?.OrgId;
            var created = await lifecycle.RegisterAppAsync(req, ct, orgId);
            return Results.Created($"/api/v1/admin/apps/{created.AppId}", created);
        }).WithName("RegisterApplication");

        // Org-Scoped Audit Trail (only returns audit events for apps/entities owned by the caller's organization)
        var adminObsGroup = app.MapGroup("/api/v1/admin")
            .RequireAuthorization("PlatformAdminOnly");

        static async Task<IResult> QueryOrgScopedAuditTrailAsync(
            HttpContext http,
            string? appId,
            string? tenantId,
            string? category,
            string? outcome,
            string? search,
            int? limit,
            IAuthzStore store,
            CancellationToken ct)
        {
            var effectiveLimit = Math.Clamp(limit ?? 200, 1, 1000);
            if (http.Items[UserSessionAuthHandler.UserItemKey] is not AuthenticatedUserDto authUser)
                return Results.Ok(await store.QueryAuditTrailAsync(appId, category, outcome, search, effectiveLimit, ct, tenantId));

            var orgAppIds = (await store.ListAppsAsync(ct, authUser.OrgId))
                .Select(a => a.AppId)
                .ToHashSet(StringComparer.Ordinal);

            if (!string.IsNullOrWhiteSpace(appId))
            {
                if (!orgAppIds.Contains(appId.Trim()))
                    return Results.Problem(title: "Cross-Organization Access Denied", detail: $"Application '{appId}' does not belong to organization '{authUser.OrgName}'.", statusCode: StatusCodes.Status403Forbidden);

                return Results.Ok(await store.QueryAuditTrailAsync(appId.Trim(), category, outcome, search, effectiveLimit, ct, tenantId));
            }

            if (orgAppIds.Count == 0)
            {
                return Results.Ok(new AuditTrailResponseDto(
                    new AuditTrailSummaryDto(0, 0, 0, 0, 0, 0, 0),
                    []));
            }

            var mergedEvents = new List<AuditTrailEventDto>();
            foreach (var ownedAppId in orgAppIds)
            {
                var appAudit = await store.QueryAuditTrailAsync(ownedAppId, category, outcome, search, effectiveLimit, ct, tenantId);
                mergedEvents.AddRange(appAudit.Events);
            }

            var ordered = mergedEvents
                .OrderByDescending(e => e.TimestampUtc)
                .Take(effectiveLimit)
                .ToList();

            var evals = ordered.Where(e => e.Category == "PolicyEvaluation").ToList();
            var avgMs = evals.Count > 0 ? evals.Where(e => e.DurationMs.HasValue).Select(e => e.DurationMs!.Value).DefaultIfEmpty(0).Average() : 0;
            var summary = new AuditTrailSummaryDto(
                TotalEvents: ordered.Count,
                PolicyChangeCount: ordered.Count(e => e.Category == "PolicyChange"),
                PolicyEvaluationCount: evals.Count,
                RoleGrantCount: ordered.Count(e => e.Category == "RoleGrant"),
                AllowedEvaluations: evals.Count(e => e.Outcome == "Allow"),
                DeniedEvaluations: evals.Count(e => e.Outcome == "Deny"),
                AvgEvaluationDurationMs: Math.Round(avgMs, 3));

            return Results.Ok(new AuditTrailResponseDto(summary, ordered));
        }

        adminObsGroup.MapGet("/audit-trail", QueryOrgScopedAuditTrailAsync)
            .WithName("QueryGlobalAuditTrail");

        app.MapGet("/api/v1/org/audit-trail", QueryOrgScopedAuditTrailAsync)
            .RequireAuthorization("PlatformAdminOnly")
            .WithName("QueryOrgAuditTrail");

        // Sentinel Service Operator System Health Dashboard (Service/Infra Admin Only — blocked for end-user org sessions)
        adminObsGroup.MapGet("/health/components", async (
            HttpContext http,
            Platform.Authz.Infrastructure.Health.SystemHealthService healthService,
            CancellationToken ct) =>
        {
            if (http.Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto)
                return Results.Problem(title: "Forbidden", detail: "System health telemetry is restricted to Sentinel service administrators.", statusCode: StatusCodes.Status403Forbidden);

            return Results.Ok(await healthService.CollectHealthAsync(ct));
        })
        .WithName("GetSystemHealthDashboard");

        // Sentinel Service Operator OpenTelemetry / Jaeger Trace Diagnostics (Service/Infra Admin Only)
        adminObsGroup.MapGet("/telemetry/otel", async (
            HttpContext http,
            string? service,
            string? search,
            string? status,
            double? minDurationMs,
            int? limit,
            Platform.Authz.Infrastructure.Health.OtelDiagnosticsService otel,
            CancellationToken ct) =>
        {
            if (http.Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto)
                return Results.Problem(title: "Forbidden", detail: "OpenTelemetry diagnostics are restricted to Sentinel service administrators.", statusCode: StatusCodes.Status403Forbidden);

            return Results.Ok(await otel.CollectDiagnosticsAsync(search, status, minDurationMs, limit ?? 100, ct, service));
        })
        .WithName("GetOtelDiagnostics");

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
        })
        .RequireKeyPermission("policies", "write")
        .WithName("PublishPolicyBundle");

        appGroup.MapGet("/policy-bundles/versions", async (
            string appId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListVersionsAsync(appId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("ListPolicyVersions");

        appGroup.MapGet("/policy-bundles/versions/{version:long}", async (
            string appId,
            long version,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.GetVersionDetailAsync(appId, version, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("GetPolicyVersionDetail");

        appGroup.MapPost("/policy-bundles/versions/{version:long}/activate", async (
            string appId,
            long version,
            ActivateVersionRequest req,
            ClaimsPrincipal user,
            PolicyLifecycleService lifecycle,
            IPolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var govSettings = await governance.GetGovernanceSettingsAsync(appId, ct);
            if (govSettings.RequireFourEyesApproval)
            {
                return Results.Problem(
                    title: "4-Eyes Policy Approval Required",
                    detail: $"Direct activation is disabled for '{appId}'. Submit an approval request via POST /api/v1/apps/{appId}/policies/default/versions/{version}/approval-requests and have a second administrator approve it.",
                    statusCode: StatusCodes.Status409Conflict);
            }
            var actor = user.Identity?.Name ?? "platform-admin";
            var res = await lifecycle.ActivateExistingVersionAsync(appId, version, req, actor, ct);
            return Results.Ok(res);
        })
        .RequireKeyPermission("policies", "activate", requirePlatformAdminForNonKeyCallers: true)
        .WithName("ActivateOrRollbackPolicyVersion");

        appGroup.MapGet("/policy-bundles/activations", async (
            string appId,
            string? policyId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListActivationHistoryAsync(appId, ct, policyId)))
            .RequireKeyPermission("policies", "read")
            .WithName("ListPolicyActivationHistory");

        appGroup.MapGet("/audit-trail", async (
            string appId,
            string? tenantId,
            string? category,
            string? outcome,
            string? search,
            int? limit,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.QueryAuditTrailAsync(appId, category, outcome, search, limit ?? 200, ct, tenantId)))
            .RequireKeyPermission("audit", "read")
            .WithName("QueryAppAuditTrail");

        // 2b. Named Policy Profiles (1..N per App) & App Sub-Tenants (N:1 Policy Assignment)
        appGroup.MapGet("/policies", async (
            string appId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListPoliciesAsync(appId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("ListAppPolicies");

        appGroup.MapPost("/policies", async (
            string appId,
            CreateAppPolicyRequest req,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
        {
            var created = await lifecycle.CreatePolicyAsync(appId, req, ct);
            return Results.Created($"/api/v1/apps/{appId}/policies/{created.PolicyId}", created);
        })
        .RequireKeyPermission("policies", "write")
        .WithName("CreateAppPolicy");

        appGroup.MapPost("/policies/{policyId}/bundles", async (
            string appId,
            string policyId,
            PublishPolicyBundleRequest req,
            ClaimsPrincipal user,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-developer";
            var res = await lifecycle.PublishBundleAsync(appId, req, actor, ct, policyId);
            return Results.Created($"/api/v1/apps/{appId}/policies/{policyId}/versions/{res.AssignedVersion}", res);
        })
        .RequireKeyPermission("policies", "write", subResourceRouteKey: "policyId")
        .WithName("PublishNamedPolicyBundle");

        appGroup.MapGet("/policies/{policyId}/versions", async (
            string appId,
            string policyId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListVersionsAsync(appId, ct, policyId)))
            .RequireKeyPermission("policies", "read", subResourceRouteKey: "policyId")
            .WithName("ListNamedPolicyVersions");

        appGroup.MapGet("/policies/{policyId}/versions/{version:long}", async (
            string appId,
            string policyId,
            long version,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.GetVersionDetailAsync(appId, version, ct, policyId)))
            .RequireKeyPermission("policies", "read", subResourceRouteKey: "policyId")
            .WithName("GetNamedPolicyVersionDetail");

        appGroup.MapPost("/policies/{policyId}/versions/{version:long}/activate", async (
            string appId,
            string policyId,
            long version,
            ActivateVersionRequest req,
            ClaimsPrincipal user,
            PolicyLifecycleService lifecycle,
            IPolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var govSettings = await governance.GetGovernanceSettingsAsync(appId, ct);
            if (govSettings.RequireFourEyesApproval)
            {
                return Results.Problem(
                    title: "4-Eyes Policy Approval Required",
                    detail: $"Direct activation is disabled for '{appId}'. Submit an approval request via POST /api/v1/apps/{appId}/policies/{policyId}/versions/{version}/approval-requests and have a second administrator approve it.",
                    statusCode: StatusCodes.Status409Conflict);
            }
            var actor = user.Identity?.Name ?? "platform-admin";
            var res = await lifecycle.ActivateExistingVersionAsync(appId, version, req, actor, ct, policyId);
            return Results.Ok(res);
        })
        .RequireKeyPermission("policies", "activate", subResourceRouteKey: "policyId", requirePlatformAdminForNonKeyCallers: true)
        .WithName("ActivateOrRollbackNamedPolicyVersion");

        appGroup.MapGet("/tenants", async (
            string appId,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.ListTenantsAsync(appId, ct)))
            .RequireKeyPermission("tenants", "read")
            .WithName("ListAppTenants");

        appGroup.MapPost("/tenants", async (
            string appId,
            RegisterAppTenantRequest req,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
        {
            var created = await lifecycle.RegisterOrUpdateTenantAsync(appId, req, ct);
            return Results.Created($"/api/v1/apps/{appId}/tenants/{created.TenantId}", created);
        })
        .RequireKeyPermission("tenants", "write")
        .WithName("RegisterAppTenant");

        appGroup.MapPut("/tenants/{tenantId}/policy", async (
            string appId,
            string tenantId,
            AssignTenantPolicyRequest req,
            PolicyLifecycleService lifecycle,
            CancellationToken ct) =>
            Results.Ok(await lifecycle.AssignTenantPolicyAsync(appId, tenantId, req, ct)))
            .RequireKeyPermission("tenants", "write", subResourceRouteKey: "tenantId")
            .WithName("AssignTenantPolicy");

        // 3. Stateless Plain-English to Cedar Policy Generator (Never persists or activates!)
        appGroup.MapPost("/policies/generate", async (
            string appId,
            GenerateCedarRequest req,
            INaturalLanguageCedarGenerator generator,
            CancellationToken ct) =>
            Results.Ok(await generator.GenerateAsync(appId, req, ct)))
            .RequireKeyPermission("policies", "generate")
            .WithName("GenerateCedarPolicyFromPlainEnglish");

        // 4. PIP Entities, Non-User ServicePrincipals / M2M Clients & Temporary JIT Roles
        appGroup.MapPut("/entities", async (
            string appId,
            SyncEntitiesRequest req,
            PrincipalManagementService principals,
            CancellationToken ct) =>
            Results.Ok(await principals.SyncEntitiesAsync(appId, req, ct)))
            .RequireKeyPermission("entities", "write")
            .WithName("SyncEntities");

        appGroup.MapGet("/entities", async (
            string appId,
            string? entityType,
            string? tenantId,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.ListEntitiesAsync(appId, entityType, ct, tenantId)))
            .RequireKeyPermission("entities", "read")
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
        })
        .RequireKeyPermission("entities", "write")
        .WithName("RegisterServiceOrM2mPrincipal");

        appGroup.MapGet("/m2m-clients", async (
            string appId,
            IAuthzStore store,
            CancellationToken ct) =>
            Results.Ok(await store.ListM2mClientsAsync(appId, ct)))
            .RequireKeyPermission("entities", "read")
            .WithName("ListM2mClients");

        appGroup.MapGet("/role-grants", async (
            string appId,
            string? tenantId,
            PrincipalManagementService principals,
            CancellationToken ct) =>
            Results.Ok(await principals.ListAppRoleGrantsAsync(appId, ct, tenantId)))
            .RequireKeyPermission("roles", "read")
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
        })
        .RequireKeyPermission("roles", "write")
        .WithName("GrantPermanentRole");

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
        })
        .RequireKeyPermission("roles", "write")
        .WithName("GrantTemporaryRole");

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
        })
        .RequireKeyPermission("roles", "delete")
        .WithName("RevokeRoleGrant");

        // 5. Scoped App API Keys (show-once plaintext, configurable lifetime, fine-grained resource/action policy, pluggable secret storage)
        appGroup.MapGet("/api-keys", async (
            string appId,
            AppKeyManagementService keys,
            CancellationToken ct) =>
            Results.Ok(await keys.ListKeysAsync(appId, ct)))
            .RequireKeyPermission("keys", "read")
            .WithName("ListAppApiKeys");

        appGroup.MapPost("/api-keys", async (
            string appId,
            CreateAppKeyRequest req,
            ClaimsPrincipal user,
            AppKeyManagementService keys,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-admin";
            var created = await keys.CreateKeyAsync(appId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/api-keys/{created.Metadata.KeyId}", created);
        })
        .RequireKeyPermission("keys", "write")
        .WithName("CreateAppApiKey");

        appGroup.MapPost("/api-keys/external", async (
            string appId,
            RegisterExternalAppKeyRequest req,
            ClaimsPrincipal user,
            AppKeyManagementService keys,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-admin";
            var registered = await keys.RegisterExternalKeyAsync(appId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/api-keys/{registered.KeyId}", registered);
        })
        .RequireKeyPermission("keys", "write")
        .WithName("RegisterExternalAppApiKey");

        appGroup.MapPut("/api-keys/{keyId}/policy", async (
            string appId,
            string keyId,
            UpdateAppKeyPolicyRequest req,
            AppKeyManagementService keys,
            CancellationToken ct) =>
        {
            var updated = await keys.UpdateKeyPolicyAsync(appId, keyId, req, ct);
            return updated is not null ? Results.Ok(updated) : Results.NotFound();
        })
        .RequireKeyPermission("keys", "write", subResourceRouteKey: "keyId")
        .WithName("UpdateAppApiKeyPolicy");

        appGroup.MapDelete("/api-keys/{keyId}", async (
            string appId,
            string keyId,
            AppKeyManagementService keys,
            CancellationToken ct) =>
        {
            var revoked = await keys.RevokeKeyAsync(appId, keyId, ct);
            return revoked ? Results.NoContent() : Results.NotFound();
        })
        .RequireKeyPermission("keys", "delete", subResourceRouteKey: "keyId")
        .WithName("RevokeAppApiKey");

        return app;
    }
}
