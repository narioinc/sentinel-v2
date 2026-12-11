using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Enterprise.Compliance;
using Platform.Authz.Enterprise.Workflows;

namespace Platform.Authz.Enterprise;

public static class EnterpriseSuiteEndpoints
{
    public static void Map(RouteGroupBuilder appGroup, KeyPermissionDecorator requireKeyPerm)
    {
        // =====================================================================
        // 1. Access Reviews & Recertification Campaigns
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPost("/enterprise/access-reviews", async (
                string appId,
                CreateAccessReviewCampaignRequest req,
                ClaimsPrincipal user,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                var created = await compliance.CreateAccessReviewCampaignAsync(appId, req, actor, ct);
                return Results.Created($"/api/v1/apps/{appId}/enterprise/access-reviews/{created.CampaignId}", created);
            }),
            "roles", "write", null, true)
            .WithName("CreateAccessReviewCampaign");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/access-reviews", async (
                string appId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.ListAccessReviewCampaignsAsync(appId, ct))),
            "roles", "read")
            .WithName("ListAccessReviewCampaigns");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/access-reviews/{campaignId}/items/{itemId}/decision", async (
                string appId,
                string campaignId,
                string itemId,
                AccessReviewDecisionRequest req,
                ClaimsPrincipal user,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var reviewer = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await compliance.DecideAccessReviewItemAsync(appId, campaignId, itemId, req, reviewer, ct));
            }),
            "roles", "write", null, true)
            .WithName("DecideAccessReviewItem");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/access-reviews/{campaignId}/export", async (
                string appId,
                string campaignId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var csv = await compliance.ExportAccessReviewEvidenceCsvAsync(appId, campaignId, ct);
                return Results.Text(csv, "text/csv; charset=utf-8", Encoding.UTF8);
            }),
            "roles", "read")
            .WithName("ExportAccessReviewEvidence");

        // =====================================================================
        // 2. Policy Guardrails & Pre-Activation Test Suites
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPut("/enterprise/policies/{policyId}/test-suite", async (
                string appId,
                string policyId,
                UpsertPolicyTestSuiteRequest req,
                ClaimsPrincipal user,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "app-developer";
                return Results.Ok(await compliance.UpsertPolicyTestSuiteAsync(appId, req with { PolicyId = policyId }, actor, ct));
            }),
            "policies", "write", "policyId", false)
            .WithName("UpsertPolicyTestSuite");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/policies/{policyId}/test-suite", async (
                string appId,
                string policyId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var suite = await compliance.GetPolicyTestSuiteAsync(appId, policyId, ct);
                return suite is null
                    ? Results.Ok(new PolicyTestSuiteDto(appId, policyId, false, [], "none", DateTimeOffset.UtcNow))
                    : Results.Ok(suite);
            }),
            "policies", "read", "policyId", false)
            .WithName("GetPolicyTestSuite");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/policies/{policyId}/versions/{version:long}/run-tests", async (
                string appId,
                string policyId,
                long version,
                IReadOnlyList<PolicyAssertionCaseDto>? adHocCases,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.RunPolicyTestSuiteAsync(appId, policyId, version, adHocCases, ct))),
            "policies", "read", "policyId", false)
            .WithName("RunPolicyTestSuite");

        // =====================================================================
        // 3. Real-Time SIEM & Webhook Streaming
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPost("/enterprise/webhooks", async (
                string appId,
                CreateWebhookSinkRequest req,
                ClaimsPrincipal user,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                var created = await compliance.CreateWebhookSinkAsync(appId, req, actor, ct);
                return Results.Created($"/api/v1/apps/{appId}/enterprise/webhooks/{created.SinkId}", created);
            }),
            "audit", "read", null, true)
            .WithName("CreateSiemWebhookSink");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/webhooks", async (
                string appId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.ListWebhookSinksAsync(appId, ct))),
            "audit", "read")
            .WithName("ListSiemWebhookSinks");

        requireKeyPerm(
            appGroup.MapDelete("/enterprise/webhooks/{sinkId}", async (
                string appId,
                string sinkId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                await compliance.DeleteWebhookSinkAsync(appId, sinkId, ct) ? Results.NoContent() : Results.NotFound()),
            "audit", "read", null, true)
            .WithName("DeleteSiemWebhookSink");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/webhooks/{sinkId}/test", async (
                string appId,
                string sinkId,
                string? eventType,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.SendTestWebhookAsync(appId, sinkId, eventType ?? "TestEvent", ct))),
            "audit", "read", null, true)
            .WithName("TestSiemWebhookSink");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/webhooks/deliveries", async (
                string appId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.ListWebhookDeliveriesAsync(appId, ct))),
            "audit", "read")
            .WithName("ListSiemWebhookDeliveries");

        // =====================================================================
        // 4. Blast-Radius & Least-Privilege Analytics
        // =====================================================================
        requireKeyPerm(
            appGroup.MapGet("/enterprise/analytics/blast-radius/{principalId}", async (
                string appId,
                string principalId,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.GetPrincipalBlastRadiusAsync(appId, principalId, ct))),
            "audit", "read")
            .WithName("GetPrincipalBlastRadius");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/analytics/least-privilege", async (
                string appId,
                int? lookbackDays,
                EnterpriseComplianceService compliance,
                CancellationToken ct) =>
                Results.Ok(await compliance.GetLeastPrivilegeReportAsync(appId, lookbackDays ?? 90, ct))),
            "audit", "read")
            .WithName("GetLeastPrivilegeReport");

        // =====================================================================
        // 5. GitOps Policy Sync & Cryptographically Signed Bundles
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPut("/enterprise/gitops/config", async (
                string appId,
                UpsertGitOpsConfigRequest req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await workflows.UpsertGitOpsConfigAsync(appId, req, actor, ct));
            }),
            "policies", "write", null, true)
            .WithName("UpsertGitOpsConfig");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/gitops/config", async (
                string appId,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
                Results.Ok(await workflows.GetGitOpsConfigAsync(appId, ct))),
            "policies", "read")
            .WithName("GetGitOpsConfig");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/policies/{policyId}/versions/{version:long}/sign", async (
                string appId,
                string policyId,
                long version,
                SignBundleRequest? req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await workflows.SignPolicyBundleAsync(appId, policyId, version, req ?? new SignBundleRequest(), actor, ct));
            }),
            "policies", "activate", "policyId", true)
            .WithName("SignPolicyBundle");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/policies/{policyId}/versions/{version:long}/verify-signature", async (
                string appId,
                string policyId,
                long version,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
                Results.Ok(await workflows.VerifyPolicyBundleSignatureAsync(appId, policyId, version, ct))),
            "policies", "read", "policyId", false)
            .WithName("VerifyPolicyBundleSignature");

        // =====================================================================
        // 6. Self-Service JIT Break-Glass Elevation Workflows
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPost("/enterprise/break-glass", async (
                string appId,
                CreateBreakGlassRequest req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var requester = user.Identity?.Name ?? req.PrincipalId;
                var created = await workflows.SubmitBreakGlassRequestAsync(appId, req, requester, ct);
                return Results.Created($"/api/v1/apps/{appId}/enterprise/break-glass/{created.RequestId}", created);
            }),
            "roles", "read")
            .WithName("SubmitBreakGlassRequest");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/break-glass", async (
                string appId,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
                Results.Ok(await workflows.ListBreakGlassRequestsAsync(appId, ct))),
            "roles", "read")
            .WithName("ListBreakGlassRequests");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/break-glass/{requestId}/approve", async (
                string appId,
                string requestId,
                ReviewBreakGlassRequest? req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var reviewer = user.Identity?.Name ?? "platform-admin";
                try
                {
                    return Results.Ok(await workflows.ApproveBreakGlassRequestAsync(
                        appId, requestId, reviewer, req ?? new ReviewBreakGlassRequest(), ct));
                }
                catch (InvalidOperationException ex) when (ex is not EnterpriseFeatureUnavailableException)
                {
                    return Results.Problem(title: "Break-Glass Approval Rejected", detail: ex.Message, statusCode: StatusCodes.Status409Conflict);
                }
            }),
            "roles", "write", null, true)
            .WithName("ApproveBreakGlassRequest");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/break-glass/{requestId}/reject", async (
                string appId,
                string requestId,
                ReviewBreakGlassRequest? req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var reviewer = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await workflows.RejectBreakGlassRequestAsync(
                    appId, requestId, reviewer, req ?? new ReviewBreakGlassRequest(), ct));
            }),
            "roles", "write", null, true)
            .WithName("RejectBreakGlassRequest");

        // =====================================================================
        // 7. Environment Promotion Pipelines (Dev -> Staging -> Prod)
        // =====================================================================
        requireKeyPerm(
            appGroup.MapPut("/enterprise/promotions/pipeline", async (
                string appId,
                UpsertPromotionPipelineRequest req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                return Results.Ok(await workflows.UpsertPromotionPipelineAsync(appId, req, actor, ct));
            }),
            "policies", "activate", null, true)
            .WithName("UpsertPromotionPipeline");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/promotions/pipeline", async (
                string appId,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
                Results.Ok(await workflows.GetPromotionPipelineAsync(appId, ct))),
            "policies", "read")
            .WithName("GetPromotionPipeline");

        requireKeyPerm(
            appGroup.MapPost("/enterprise/promotions/execute", async (
                string appId,
                ExecutePromotionRequest req,
                ClaimsPrincipal user,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
            {
                var actor = user.Identity?.Name ?? "platform-admin";
                var result = await workflows.ExecutePromotionAsync(appId, req, actor, ct);
                return result.Succeeded
                    ? Results.Ok(result)
                    : Results.Json(result, statusCode: StatusCodes.Status422UnprocessableEntity);
            }),
            "policies", "activate", null, true)
            .WithName("ExecuteEnvironmentPromotion");

        requireKeyPerm(
            appGroup.MapGet("/enterprise/promotions/history", async (
                string appId,
                EnterpriseWorkflowService workflows,
                CancellationToken ct) =>
                Results.Ok(await workflows.ListPromotionsAsync(appId, ct))),
            "policies", "read")
            .WithName("ListEnvironmentPromotions");
    }
}
