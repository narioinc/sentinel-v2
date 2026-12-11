#if SENTINEL_ENTERPRISE
using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Enterprise;
using Xunit;

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Thorough End-to-End Integration Tests for all 7 Sentinel Enterprise Suite (Sections 1 & 2) features:
/// 1. Access Reviews & Recertification Campaigns
/// 2. Policy Guardrails & Pre-Activation Test Suites + Static Analysis
/// 3. Real-Time SIEM & Webhook Streaming (HMAC-SHA256)
/// 4. Blast-Radius & Least-Privilege Analytics
/// 5. GitOps Policy Sync & Cryptographically Signed Bundles
/// 6. Self-Service JIT Break-Glass Elevation Workflows
/// 7. Environment Promotion Pipelines (Dev -> Staging -> Prod)
/// </summary>
public sealed class EnterpriseSuiteIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _adminKey = $"ee_suite_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public EnterpriseSuiteIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
        });
    }

    private HttpClient CreateAdminClient(string? actorName = null)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);
        if (!string.IsNullOrWhiteSpace(actorName))
            client.DefaultRequestHeaders.Add("X-Dev-User", actorName);
        return client;
    }

    [Fact]
    public async Task Section1_AccessReviews_TestSuites_SiemWebhooks_And_BlastRadius_WorkEndToEnd()
    {
        using var admin = CreateAdminClient();
        const string appId = "app_brand_dam";

        // 1. Access Reviews & Recertification Campaign
        var grantTarget = $"rev_user_{Guid.NewGuid():N}"[..16];
        var grantResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/principals/User/{grantTarget}/roles",
            new GrantRoleRequest("Viewer"));
        Assert.Equal(HttpStatusCode.Created, grantResp.StatusCode);

        var campResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/access-reviews",
            new CreateAccessReviewCampaignRequest("Q4 SOC2 Recertification", "Quarterly check", 14, IncludeApiKeys: true));
        Assert.Equal(HttpStatusCode.Created, campResp.StatusCode);
        var campaign = await campResp.Content.ReadFromJsonAsync<AccessReviewCampaignDto>();
        Assert.NotNull(campaign);
        Assert.Equal("Open", campaign!.Status);

        var targetItem = campaign.Items.First(i => i.SubjectDisplay == $"User::{grantTarget}");
        var revokeDecision = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/access-reviews/{campaign.CampaignId}/items/{targetItem.ItemId}/decision",
            new AccessReviewDecisionRequest("Revoke", "User left team"));
        Assert.Equal(HttpStatusCode.OK, revokeDecision.StatusCode);
        var updatedCampaign = await revokeDecision.Content.ReadFromJsonAsync<AccessReviewCampaignDto>();
        Assert.Equal("Revoked", updatedCampaign!.Items.First(i => i.ItemId == targetItem.ItemId).Status);

        // Export CSV evidence
        var csvResp = await admin.GetAsync($"/api/v1/apps/{appId}/enterprise/access-reviews/{campaign.CampaignId}/export");
        Assert.Equal(HttpStatusCode.OK, csvResp.StatusCode);
        var csvBody = await csvResp.Content.ReadAsStringAsync();
        Assert.Contains(grantTarget, csvBody);
        Assert.Contains("Revoked", csvBody);

        // 2. Policy Guardrails & Pre-Activation Test Suites
        var suiteResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/policies/default/test-suite",
            new UpsertPolicyTestSuiteRequest(
                PolicyId: "default",
                BlockActivationOnFailure: true,
                Cases:
                [
                    new PolicyAssertionCaseDto("c1", "Viewer can View", "User", "alice", ["Viewer"], "View", "Asset", "hero-banner-q4", ResourceAttributes: new() { ["owner"] = "alice", ["isArchived"] = false }, ExpectedAllowed: true),
                    new PolicyAssertionCaseDto("c2", "Viewer cannot Delete", "User", "alice", ["Viewer"], "Delete", "Asset", "hero-banner-q4", ResourceAttributes: new() { ["owner"] = "alice", ["isArchived"] = false }, ExpectedAllowed: false)
                ]));
        Assert.Equal(HttpStatusCode.OK, suiteResp.StatusCode);

        var runResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/policies/default/versions/2/run-tests",
            (object?)null);
        Assert.Equal(HttpStatusCode.OK, runResp.StatusCode);
        var runResult = await runResp.Content.ReadFromJsonAsync<PolicyTestRunResultDto>();
        Assert.NotNull(runResult);
        Assert.True(runResult!.AllPassed);
        Assert.Equal(2, runResult.PassedCount);
        Assert.Equal(0, runResult.FailedCount);

        // 3. Real-Time SIEM Webhooks (reject insecure http://, accept simulate://, sign & deliver)
        var badWh = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/webhooks",
            new CreateWebhookSinkRequest("Insecure", "GenericWebhook", "http://evil.internal/hook"));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, badWh.StatusCode);

        var whResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/webhooks",
            new CreateWebhookSinkRequest("Splunk HEC", "SplunkHec", "simulate://splunk.internal/hec", "super-secret"));
        Assert.Equal(HttpStatusCode.Created, whResp.StatusCode);
        var sink = await whResp.Content.ReadFromJsonAsync<WebhookSinkDto>();

        var testDeliveryResp = await admin.PostAsync($"/api/v1/apps/{appId}/enterprise/webhooks/{sink!.SinkId}/test?eventType=PolicyActivated", null);
        Assert.Equal(HttpStatusCode.OK, testDeliveryResp.StatusCode);
        var delivery = await testDeliveryResp.Content.ReadFromJsonAsync<WebhookDeliveryRecordDto>();
        Assert.Equal("Simulated", delivery!.Status);
        Assert.Equal(64, delivery.SignatureSha256.Length);

        var deliveries = await admin.GetFromJsonAsync<List<WebhookDeliveryRecordDto>>($"/api/v1/apps/{appId}/enterprise/webhooks/deliveries");
        Assert.Contains(deliveries!, d => d.DeliveryId == delivery.DeliveryId);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/apps/{appId}/enterprise/webhooks/{sink.SinkId}")).StatusCode);

        // 4. Blast-Radius & Least-Privilege Analytics
        var blast = await admin.GetFromJsonAsync<PrincipalBlastRadiusDto>($"/api/v1/apps/{appId}/enterprise/analytics/blast-radius/alice");
        Assert.NotNull(blast);
        Assert.Equal("alice", blast!.PrincipalId);

        var lp = await admin.GetFromJsonAsync<LeastPrivilegeReportDto>($"/api/v1/apps/{appId}/enterprise/analytics/least-privilege?lookbackDays=90");
        Assert.NotNull(lp);
        Assert.Equal(90, lp!.LookbackDays);
    }

    [Fact]
    public async Task Section2_GitOpsSignedBundles_BreakGlassJit_And_PromotionPipelines_WorkEndToEnd()
    {
        using var admin = CreateAdminClient();
        const string appId = "app_brand_dam";

        // 5. GitOps Policy Sync & Cryptographically Signed Bundles
        var gitResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/gitops/config",
            new UpsertGitOpsConfigRequest("https://github.com/acme/sentinel-policies", "main", "brand-dam/", RequireSignedBundles: true));
        Assert.Equal(HttpStatusCode.OK, gitResp.StatusCode);

        var verifyBefore = await admin.GetFromJsonAsync<BundleSignatureVerificationDto>(
            $"/api/v1/apps/{appId}/enterprise/policies/default/versions/2/verify-signature");
        Assert.False(verifyBefore!.IsSigned);

        var signResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/policies/default/versions/2/sign",
            new SignBundleRequest("abc1234", "main", "prod-key-1"));
        Assert.Equal(HttpStatusCode.OK, signResp.StatusCode);

        var verifyAfter = await admin.GetFromJsonAsync<BundleSignatureVerificationDto>(
            $"/api/v1/apps/{appId}/enterprise/policies/default/versions/2/verify-signature");
        Assert.True(verifyAfter!.IsSigned);
        Assert.True(verifyAfter.SignatureValid);
        Assert.True(verifyAfter.ChecksumMatchesCurrentBundle);

        // 6. Self-Service JIT Break-Glass Elevation (4-Eyes self-approval lock + live JIT role grant!)
        var bgPrincipal = $"bg_dev_{Guid.NewGuid():N}"[..16];

        // Initially denied Delete
        var beforeCan = await (await admin.PostAsJsonAsync($"/api/v1/apps/{appId}/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", bgPrincipal), "Publish", new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(beforeCan!.Allowed);

        // Create two real distinct Org Admins for 4-Eyes break-glass verification
        using var requesterClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        Assert.Equal(HttpStatusCode.OK, (await requesterClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock", "password"))).StatusCode);

        var approverId = $"sec_app_{Guid.NewGuid():N}"[..14];
        Assert.Equal(HttpStatusCode.Created, (await requesterClient.PostAsJsonAsync("/api/v1/org/users",
            new CreateOrgUserRequest(
                UserId: approverId,
                Email: $"{approverId}@example.com",
                DisplayName: "Security Approver",
                Role: "Admin",
                Password: "Password123!",
                AssignedAppIds: [appId]))).StatusCode);

        using var approverClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        Assert.Equal(HttpStatusCode.OK, (await approverClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(approverId, "Password123!"))).StatusCode);

        var bgSubmit = await requesterClient.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/break-glass",
            new CreateBreakGlassRequest(bgPrincipal, "Publisher", 30, "INC-7742", "Urgent release publish"));
        Assert.Equal(HttpStatusCode.Created, bgSubmit.StatusCode);
        var bgReq = await bgSubmit.Content.ReadFromJsonAsync<BreakGlassRequestDto>();
        Assert.Equal("Pending", bgReq!.Status);

        // Self-approval MUST fail with 409 Conflict
        var selfApprove = await requesterClient.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/break-glass/{bgReq.RequestId}/approve",
            new ReviewBreakGlassRequest("self"));
        Assert.Equal(HttpStatusCode.Conflict, selfApprove.StatusCode);

        // Second admin approves -> real expiring JIT role grant issued immediately!
        var approveResp = await approverClient.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/break-glass/{bgReq.RequestId}/approve",
            new ReviewBreakGlassRequest("Verified INC-7742"));
        Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);
        var approvedBg = await approveResp.Content.ReadFromJsonAsync<BreakGlassRequestDto>();
        Assert.Equal("Approved", approvedBg!.Status);
        Assert.False(string.IsNullOrWhiteSpace(approvedBg.IssuedGrantId));
        Assert.NotNull(approvedBg.ExpiresAtUtc);

        // Now live PDP allows Publish for bgPrincipal!
        var afterCan = await (await admin.PostAsJsonAsync($"/api/v1/apps/{appId}/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", bgPrincipal), "Publish", new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(afterCan!.Allowed);

        // 7. Environment Promotion Pipelines (Default prod gate blocks without second approver & replay regressions;
        //    configuring pipeline & passing all gates succeeds and records promotion history)
        var blockedPromo = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/promotions/execute",
            new ExecutePromotionRequest("staging", "prod", 2, "Promote without second approver"));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, blockedPromo.StatusCode);
        var blockedBody = await blockedPromo.Content.ReadFromJsonAsync<PromotionRecordDto>();
        Assert.False(blockedBody!.Succeeded);

        // Configure explicit Dev -> Staging -> Prod pipeline (signed bundle + test suite + 2nd approver for prod)
        var pipeResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/promotions/pipeline",
            new UpsertPromotionPipelineRequest([
                new EnvironmentStageGateDto("dev", "default", false, false, false, false),
                new EnvironmentStageGateDto("staging", "default", true, false, false, false),
                new EnvironmentStageGateDto("prod", "default", true, true, false, true)
            ]));
        Assert.Equal(HttpStatusCode.OK, pipeResp.StatusCode);

        var okPromo = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/enterprise/promotions/execute",
            new ExecutePromotionRequest("staging", "prod", 2, "Co-approved prod release", SecondApprover: "lead-approver"));
        var okRaw = await okPromo.Content.ReadAsStringAsync();
        Assert.True(okPromo.StatusCode == HttpStatusCode.OK, $"Expected 200 OK, got {okPromo.StatusCode}: {okRaw}");
        var okBody = System.Text.Json.JsonSerializer.Deserialize<PromotionRecordDto>(okRaw, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        Assert.True(okBody!.Succeeded);
        Assert.All(okBody.GateChecks, g => Assert.True(g.Passed));

        var history = await admin.GetFromJsonAsync<List<PromotionRecordDto>>($"/api/v1/apps/{appId}/enterprise/promotions/history");
        Assert.True(history!.Count >= 2);
    }
}
#endif
