using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Enterprise.Governance;

public static class EnterpriseGovernanceAndScimEndpoints
{
    public static void Map(RouteGroupBuilder appGroup, KeyPermissionDecorator requireKeyPerm)
    {
        // 1. "What-If" Historical Audit Replay
        requireKeyPerm(
            appGroup.MapPost("/policies/{policyId}/versions/{version:long}/replay", async (
                string appId,
                string policyId,
                long version,
                PolicyReplayRequest? req,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var result = await governance.ReplayHistoricalAuditAsync(
                    appId, policyId, version, req ?? new PolicyReplayRequest(), ct);
                return Results.Ok(result);
            }),
            "policies", "read", "policyId", false)
            .WithName("ReplayPolicyAgainstHistoricalAudit");

        // 2. Optional 4-Eyes Policy Approval Settings & Workflow
        requireKeyPerm(
            appGroup.MapGet("/governance/settings", async (
                string appId,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
                Results.Ok(await governance.GetGovernanceSettingsAsync(appId, ct))),
            "policies", "read")
            .WithName("GetAppGovernanceSettings");

        requireKeyPerm(
            appGroup.MapPut("/governance/settings", async (
                string appId,
                UpdateAppGovernanceSettingsRequest req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await governance.UpdateGovernanceSettingsAsync(appId, req, actor, ct));
            }),
            "policies", "activate", null, true)
            .WithName("UpdateAppGovernanceSettings");

        requireKeyPerm(
            appGroup.MapPost("/policies/{policyId}/versions/{version:long}/approval-requests", async (
                string appId,
                string policyId,
                long version,
                CreatePolicyApprovalRequest? req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "app-developer";
                var created = await governance.SubmitApprovalRequestAsync(
                    appId, policyId, version, req ?? new CreatePolicyApprovalRequest(), actor, ct);
                return Results.Created($"/api/v1/apps/{appId}/approval-requests/{created.ApprovalId}", created);
            }),
            "policies", "write", "policyId", false)
            .WithName("SubmitPolicyApprovalRequest");

        requireKeyPerm(
            appGroup.MapGet("/approval-requests", async (
                string appId,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
                Results.Ok(await governance.ListApprovalRequestsAsync(appId, ct))),
            "policies", "read")
            .WithName("ListPolicyApprovalRequests");

        requireKeyPerm(
            appGroup.MapPost("/approval-requests/{approvalId}/approve", async (
                string appId,
                string approvalId,
                ReviewPolicyApprovalRequest? req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var reviewer = user.Identity?.Name ?? "platform-admin";
                try
                {
                    var approved = await governance.ApproveRequestAsync(
                        appId, approvalId, reviewer, req ?? new ReviewPolicyApprovalRequest(), ct);
                    return Results.Ok(approved);
                }
                catch (InvalidOperationException ex) when (ex is not EnterpriseFeatureUnavailableException)
                {
                    return Results.Problem(
                        title: "Policy Approval Rejected",
                        detail: ex.Message,
                        statusCode: StatusCodes.Status409Conflict);
                }
            }),
            "policies", "activate", null, true)
            .WithName("ApprovePolicyRequest");

        requireKeyPerm(
            appGroup.MapPost("/approval-requests/{approvalId}/reject", async (
                string appId,
                string approvalId,
                ReviewPolicyApprovalRequest? req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var reviewer = user.Identity?.Name ?? "platform-admin";
                var rejected = await governance.RejectRequestAsync(
                    appId, approvalId, reviewer, req ?? new ReviewPolicyApprovalRequest(), ct);
                return Results.Ok(rejected);
            }),
            "policies", "activate", null, true)
            .WithName("RejectPolicyRequest");

        // 3. Tamper-Evident Audit Hash Chain Verification & SIEM Export
        requireKeyPerm(
            appGroup.MapGet("/audit-trail/verify", async (
                string appId,
                int? limit,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var (_, verification) = await governance.BuildAndVerifyAuditChainAsync(appId, limit ?? 500, persistCheckpoint: true, ct);
                return Results.Ok(verification);
            }),
            "audit", "read")
            .WithName("VerifyAuditTrailChain");

        requireKeyPerm(
            appGroup.MapGet("/audit-trail/export", async (
                string appId,
                string? format,
                int? limit,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var (chained, _) = await governance.BuildAndVerifyAuditChainAsync(appId, limit ?? 500, persistCheckpoint: false, ct);
                var fmt = (format ?? "ndjson").Trim().ToLowerInvariant();
                if (fmt == "csv")
                {
                    var csv = governance.FormatAuditAsCsv(chained);
                    return Results.Text(csv, "text/csv; charset=utf-8", Encoding.UTF8);
                }
                var ndjson = governance.FormatAuditAsNdjson(chained);
                return Results.Text(ndjson, "application/x-ndjson; charset=utf-8", Encoding.UTF8);
            }),
            "audit", "read")
            .WithName("ExportAuditTrailForSiem");

        // 4. SCIM 2.0 Provisioning (Users & Groups -> Sentinel PIP)
        requireKeyPerm(
            appGroup.MapGet("/scim/v2/Users", async (
                string appId,
                string? tenantId,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
                Results.Ok(await governance.ListScimUsersAsync(appId, tenantId, ct))),
            "entities", "read")
            .WithName("ScimListUsers");

        requireKeyPerm(
            appGroup.MapPost("/scim/v2/Users", async (
                string appId,
                ScimCreateUserRequest req,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var created = await governance.ProvisionScimUserAsync(appId, req, ct);
                return Results.Created($"/api/v1/apps/{appId}/scim/v2/Users/{created.Id}", created);
            }),
            "entities", "write")
            .WithName("ScimCreateUser");

        requireKeyPerm(
            appGroup.MapDelete("/scim/v2/Users/{userId}", async (
                string appId,
                string userId,
                string? tenantId,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                await governance.DeprovisionScimUserAsync(appId, userId, tenantId, ct);
                return Results.NoContent();
            }),
            "entities", "write")
            .WithName("ScimDeleteUser");

        requireKeyPerm(
            appGroup.MapGet("/scim/v2/Groups", async (
                string appId,
                string? tenantId,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
                Results.Ok(await governance.ListScimGroupsAsync(appId, tenantId, ct))),
            "roles", "read")
            .WithName("ScimListGroups");

        requireKeyPerm(
            appGroup.MapPost("/scim/v2/Groups", async (
                string appId,
                ScimCreateGroupRequest req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "scim-provisioner";
                var created = await governance.ProvisionScimGroupAsync(appId, req, actor, ct);
                return Results.Created($"/api/v1/apps/{appId}/scim/v2/Groups/{created.Id}", created);
            }),
            "roles", "write")
            .WithName("ScimCreateGroup");

        requireKeyPerm(
            appGroup.MapPatch("/scim/v2/Groups/{groupName}", async (
                string appId,
                string groupName,
                ScimPatchGroupRequest req,
                ClaimsPrincipal user,
                IPolicyGovernanceService governance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "scim-provisioner";
                var updated = await governance.PatchScimGroupAsync(appId, groupName, req, actor, ct);
                return Results.Ok(updated);
            }),
            "roles", "write")
            .WithName("ScimPatchGroup");
    }
}
