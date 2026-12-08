using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

public static class GovernanceAndScimEndpoints
{
    public static IEndpointRouteBuilder MapGovernanceAndScimEndpoints(this IEndpointRouteBuilder app)
    {
        var store = app.ServiceProvider.GetRequiredService<IAuthzStore>();

        var appGroup = app.MapGroup("/api/v1/apps/{appId}")
            .RequireAuthorization()
            .AddEndpointFilter(new AppScopeEndpointFilter(store));

        // --------------------------------------------------------------------
        // 1. "What-If" Historical Audit Replay
        // --------------------------------------------------------------------
        appGroup.MapPost("/policies/{policyId}/versions/{version:long}/replay", async (
            string appId,
            string policyId,
            long version,
            PolicyReplayRequest? req,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var result = await governance.ReplayHistoricalAuditAsync(
                appId, policyId, version, req ?? new PolicyReplayRequest(), ct);
            return Results.Ok(result);
        })
        .RequireKeyPermission("policies", "read", subResourceRouteKey: "policyId")
        .WithName("ReplayPolicyAgainstHistoricalAudit");

        // --------------------------------------------------------------------
        // 2. Optional 4-Eyes Policy Approval Settings & Workflow
        // --------------------------------------------------------------------
        appGroup.MapGet("/governance/settings", async (
            string appId,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
            Results.Ok(await governance.GetGovernanceSettingsAsync(appId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("GetAppGovernanceSettings");

        appGroup.MapPut("/governance/settings", async (
            string appId,
            UpdateAppGovernanceSettingsRequest req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "platform-admin";
            return Results.Ok(await governance.UpdateGovernanceSettingsAsync(appId, req, actor, ct));
        })
        .RequireKeyPermission("policies", "activate", requirePlatformAdminForNonKeyCallers: true)
        .WithName("UpdateAppGovernanceSettings");

        appGroup.MapPost("/policies/{policyId}/versions/{version:long}/approval-requests", async (
            string appId,
            string policyId,
            long version,
            CreatePolicyApprovalRequest? req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "app-developer";
            var created = await governance.SubmitApprovalRequestAsync(
                appId, policyId, version, req ?? new CreatePolicyApprovalRequest(), actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/approval-requests/{created.ApprovalId}", created);
        })
        .RequireKeyPermission("policies", "write", subResourceRouteKey: "policyId")
        .WithName("SubmitPolicyApprovalRequest");

        appGroup.MapGet("/approval-requests", async (
            string appId,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
            Results.Ok(await governance.ListApprovalRequestsAsync(appId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("ListPolicyApprovalRequests");

        appGroup.MapPost("/approval-requests/{approvalId}/approve", async (
            string appId,
            string approvalId,
            ReviewPolicyApprovalRequest? req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var reviewer = user.Identity?.Name ?? "platform-admin";
            try
            {
                var approved = await governance.ApproveRequestAsync(
                    appId, approvalId, reviewer, req ?? new ReviewPolicyApprovalRequest(), ct);
                return Results.Ok(approved);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Problem(
                    title: "Policy Approval Rejected",
                    detail: ex.Message,
                    statusCode: StatusCodes.Status409Conflict);
            }
        })
        .RequireKeyPermission("policies", "activate", requirePlatformAdminForNonKeyCallers: true)
        .WithName("ApprovePolicyRequest");

        appGroup.MapPost("/approval-requests/{approvalId}/reject", async (
            string appId,
            string approvalId,
            ReviewPolicyApprovalRequest? req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var reviewer = user.Identity?.Name ?? "platform-admin";
            var rejected = await governance.RejectRequestAsync(
                appId, approvalId, reviewer, req ?? new ReviewPolicyApprovalRequest(), ct);
            return Results.Ok(rejected);
        })
        .RequireKeyPermission("policies", "activate", requirePlatformAdminForNonKeyCallers: true)
        .WithName("RejectPolicyRequest");

        // --------------------------------------------------------------------
        // 3. Tamper-Evident Audit Hash Chain Verification & SIEM Export
        // --------------------------------------------------------------------
        appGroup.MapGet("/audit-trail/verify", async (
            string appId,
            int? limit,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var (_, verification) = await governance.BuildAndVerifyAuditChainAsync(appId, limit ?? 500, persistCheckpoint: true, ct);
            return Results.Ok(verification);
        })
        .RequireKeyPermission("audit", "read")
        .WithName("VerifyAuditTrailChain");

        appGroup.MapGet("/audit-trail/export", async (
            string appId,
            string? format,
            int? limit,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var (chained, verification) = await governance.BuildAndVerifyAuditChainAsync(appId, limit ?? 500, persistCheckpoint: false, ct);
            var fmt = (format ?? "ndjson").Trim().ToLowerInvariant();
            if (fmt == "csv")
            {
                var csv = PolicyGovernanceService.FormatAuditAsCsv(chained);
                return Results.Text(csv, "text/csv; charset=utf-8", Encoding.UTF8);
            }
            var ndjson = PolicyGovernanceService.FormatAuditAsNdjson(chained);
            return Results.Text(ndjson, "application/x-ndjson; charset=utf-8", Encoding.UTF8);
        })
        .RequireKeyPermission("audit", "read")
        .WithName("ExportAuditTrailForSiem");

        // --------------------------------------------------------------------
        // 4. SCIM 2.0 Provisioning (Users & Groups -> Sentinel PIP)
        // --------------------------------------------------------------------
        appGroup.MapGet("/scim/v2/Users", async (
            string appId,
            string? tenantId,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
            Results.Ok(await governance.ListScimUsersAsync(appId, tenantId, ct)))
            .RequireKeyPermission("entities", "read")
            .WithName("ScimListUsers");

        appGroup.MapPost("/scim/v2/Users", async (
            string appId,
            ScimCreateUserRequest req,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var created = await governance.ProvisionScimUserAsync(appId, req, ct);
            return Results.Created($"/api/v1/apps/{appId}/scim/v2/Users/{created.Id}", created);
        })
        .RequireKeyPermission("entities", "write")
        .WithName("ScimCreateUser");

        appGroup.MapDelete("/scim/v2/Users/{userId}", async (
            string appId,
            string userId,
            string? tenantId,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            await governance.DeprovisionScimUserAsync(appId, userId, tenantId, ct);
            return Results.NoContent();
        })
        .RequireKeyPermission("entities", "write")
        .WithName("ScimDeleteUser");

        appGroup.MapGet("/scim/v2/Groups", async (
            string appId,
            string? tenantId,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
            Results.Ok(await governance.ListScimGroupsAsync(appId, tenantId, ct)))
            .RequireKeyPermission("roles", "read")
            .WithName("ScimListGroups");

        appGroup.MapPost("/scim/v2/Groups", async (
            string appId,
            ScimCreateGroupRequest req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "scim-provisioner";
            var created = await governance.ProvisionScimGroupAsync(appId, req, actor, ct);
            return Results.Created($"/api/v1/apps/{appId}/scim/v2/Groups/{created.Id}", created);
        })
        .RequireKeyPermission("roles", "write")
        .WithName("ScimCreateGroup");

        appGroup.MapPatch("/scim/v2/Groups/{groupName}", async (
            string appId,
            string groupName,
            ScimPatchGroupRequest req,
            ClaimsPrincipal user,
            PolicyGovernanceService governance,
            CancellationToken ct) =>
        {
            var actor = user.Identity?.Name ?? "scim-provisioner";
            var updated = await governance.PatchScimGroupAsync(appId, groupName, req, actor, ct);
            return Results.Ok(updated);
        })
        .RequireKeyPermission("roles", "write")
        .WithName("ScimPatchGroup");

        return app;
    }
}
