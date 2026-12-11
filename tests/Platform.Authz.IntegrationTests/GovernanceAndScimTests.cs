#if SENTINEL_ENTERPRISE
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class GovernanceAndScimTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _ephemeralAdminKey = $"gov_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public GovernanceAndScimTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _ephemeralAdminKey);
        });
    }

    [Fact]
    public async Task WhatIfReplay_FourEyesApproval_AuditHashChain_And_ScimProvisioning_WorkEndToEnd()
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // 1. Seed a live Allow decision in the audit trail (alice is owner of hero-banner-q4)
        var canResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "alice"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4")));
        Assert.Equal(HttpStatusCode.OK, canResp.StatusCode);
        var canDto = await canResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(canDto!.Allowed);

        // Allow async audit sink a moment to flush to InMemory store
        await Task.Delay(250);

        // 2. Publish a stricter candidate version (v3) that forbids View for everyone (do NOT activate!)
        var v2 = await admin.GetFromJsonAsync<PolicyVersionDetailDto>(
            "/api/v1/apps/app_brand_dam/policies/default/versions/2");
        Assert.NotNull(v2);

        var stricterPolicies = v2!.Policies + "\n@id(\"lockdown-view\")\nforbid (principal, action == BrandDamApp::Action::\"View\", resource);\n";
        var pubResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/default/bundles",
            new PublishPolicyBundleRequest(v2.Schema, stricterPolicies, "Strict lockdown draft"));
        Assert.Equal(HttpStatusCode.Created, pubResp.StatusCode);
        var published = await pubResp.Content.ReadFromJsonAsync<PublishedPolicyBundleResponse>();
        Assert.NotNull(published);
        var candidateVersion = published!.AssignedVersion;

        // 3. What-If Historical Audit Replay against candidateVersion
        var replayResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/policies/default/versions/{candidateVersion}/replay",
            new PolicyReplayRequest(SampleSize: 50));
        Assert.Equal(HttpStatusCode.OK, replayResp.StatusCode);
        var replay = await replayResp.Content.ReadFromJsonAsync<PolicyReplayResultDto>();
        Assert.NotNull(replay);
        Assert.Equal(candidateVersion, replay!.CandidateVersion);

        // 4. Optional 4-Eyes Policy Approval Toggle + Two-Admin Workflow
        using var aliceClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var loginAlice = await aliceClient.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("sentinelmock", "password"));
        Assert.Equal(HttpStatusCode.OK, loginAlice.StatusCode);

        // Default: RequireFourEyesApproval == false
        var defaultGov = await aliceClient.GetFromJsonAsync<AppGovernanceSettingsDto>(
            "/api/v1/apps/app_brand_dam/governance/settings");
        Assert.False(defaultGov!.RequireFourEyesApproval);

        // Enable 4-Eyes Approval for app_brand_dam
        var enableGov = await aliceClient.PutAsJsonAsync(
            "/api/v1/apps/app_brand_dam/governance/settings",
            new UpdateAppGovernanceSettingsRequest(RequireFourEyesApproval: true));
        Assert.Equal(HttpStatusCode.OK, enableGov.StatusCode);

        // Direct activation MUST now be blocked with 409 Conflict!
        var blockedDirect = await aliceClient.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/policies/default/versions/{candidateVersion}/activate",
            new ActivateVersionRequest("Attempt direct activation while 4-eyes enabled"));
        Assert.Equal(HttpStatusCode.Conflict, blockedDirect.StatusCode);

        // Create second Org Admin (bob-reviewer) in the same organization
        var createBob = await aliceClient.PostAsJsonAsync(
            "/api/v1/org/users",
            new CreateOrgUserRequest("bob-reviewer", "bob-reviewer@example.com", "Bob Reviewer", "Admin", "Password123!"));
        Assert.Equal(HttpStatusCode.Created, createBob.StatusCode);

        var submitResp = await aliceClient.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/policies/default/versions/{candidateVersion}/approval-requests",
            new CreatePolicyApprovalRequest("Promote lockdown policy", IncludeReplayImpact: true));
        Assert.Equal(HttpStatusCode.Created, submitResp.StatusCode);
        var ticket = await submitResp.Content.ReadFromJsonAsync<PolicyApprovalRequestDto>();
        Assert.NotNull(ticket);
        Assert.Equal("Pending", ticket!.Status);
        Assert.Equal("sentinelmock", ticket.RequestedBy);

        // Self-approval MUST fail with 409 Conflict (4-eyes separation of duties!)
        var selfApproveResp = await aliceClient.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/approval-requests/{ticket.ApprovalId}/approve",
            new ReviewPolicyApprovalRequest("Self approve attempt", AutoActivate: true));
        Assert.Equal(HttpStatusCode.Conflict, selfApproveResp.StatusCode);

        // Second Org Admin (bob-reviewer) logs in and approves with AutoActivate = true
        using var bobClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var loginBob = await bobClient.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("bob-reviewer", "Password123!"));
        Assert.Equal(HttpStatusCode.OK, loginBob.StatusCode);

        var approveResp = await bobClient.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/approval-requests/{ticket.ApprovalId}/approve",
            new ReviewPolicyApprovalRequest("Reviewed impact and approved", AutoActivate: true));
        Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);
        var approved = await approveResp.Content.ReadFromJsonAsync<PolicyApprovalRequestDto>();
        Assert.Equal("Approved", approved!.Status);
        Assert.Equal("bob-reviewer", approved.ReviewedBy);
        Assert.NotNull(approved.ActivationResult);
        Assert.Equal(candidateVersion, approved.ActivationResult!.ActiveVersion);

        // Disable 4-Eyes Approval -> direct rollback to v2 works again!
        var disableGov = await bobClient.PutAsJsonAsync(
            "/api/v1/apps/app_brand_dam/governance/settings",
            new UpdateAppGovernanceSettingsRequest(RequireFourEyesApproval: false));
        Assert.Equal(HttpStatusCode.OK, disableGov.StatusCode);

        var rbResp = await bobClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/default/versions/2/activate",
            new ActivateVersionRequest("Rollback to v2 after approval test"));
        Assert.Equal(HttpStatusCode.OK, rbResp.StatusCode);

        // 5. Tamper-Evident Audit Hash Chain + SIEM NDJSON & CSV Export
        var verifyResp = await admin.GetFromJsonAsync<AuditChainVerificationDto>(
            "/api/v1/apps/app_brand_dam/audit-trail/verify");
        Assert.NotNull(verifyResp);
        Assert.True(verifyResp!.Verified);
        Assert.True(verifyResp.CheckpointMatched);
        Assert.Equal(64, verifyResp.ChainRootHash.Length);

        var ndjson = await admin.GetStringAsync("/api/v1/apps/app_brand_dam/audit-trail/export?format=ndjson");
        Assert.Contains("recordHash", ndjson);
        var firstLine = ndjson.Split('\n', StringSplitOptions.RemoveEmptyEntries).First();
        using (var doc = JsonDocument.Parse(firstLine))
        {
            Assert.True(doc.RootElement.TryGetProperty("prevHash", out _));
            Assert.True(doc.RootElement.TryGetProperty("recordHash", out _));
        }

        var csv = await admin.GetStringAsync("/api/v1/apps/app_brand_dam/audit-trail/export?format=csv");
        Assert.StartsWith("eventId,timestampUtc,appId,", csv);

        // 6. SCIM 2.0 User & Group Provisioning -> immediate /authorize/can effect!
        var beforeScim = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "scim-carol"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(beforeScim!.Allowed);

        var scimUserResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/scim/v2/Users",
            new ScimCreateUserRequest("scim-carol", DisplayName: "Carol SCIM", Department: "Brand"));
        Assert.Equal(HttpStatusCode.Created, scimUserResp.StatusCode);

        var scimGroupResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/scim/v2/Groups",
            new ScimCreateGroupRequest("Viewer", [new ScimGroupMemberDto("scim-carol")]));
        Assert.Equal(HttpStatusCode.Created, scimGroupResp.StatusCode);

        var afterScimGrant = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "scim-carol"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(afterScimGrant!.Allowed);

        // Remove scim-carol from Viewer via SCIM PATCH -> immediately denied again!
        var patchReq = new HttpRequestMessage(HttpMethod.Patch, "/api/v1/apps/app_brand_dam/scim/v2/Groups/Viewer")
        {
            Content = JsonContent.Create(new ScimPatchGroupRequest([
                new ScimPatchOperationDto("remove", "members", [new ScimGroupMemberDto("scim-carol")])
            ]))
        };
        var patchResp = await admin.SendAsync(patchReq);
        Assert.Equal(HttpStatusCode.OK, patchResp.StatusCode);

        var afterScimRemove = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "scim-carol"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(afterScimRemove!.Allowed);

        var delResp = await admin.DeleteAsync("/api/v1/apps/app_brand_dam/scim/v2/Users/scim-carol");
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);
    }

    [Fact]
    public async Task GrpcGovernanceAndAdminParity_WorksEndToEnd()
    {
        var jsonOpts = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        using var adminHttp = _factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // Create a developer API key for distinct-actor 4-Eyes submission
        var devKeyResp = await adminHttp.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/api-keys",
            new CreateAppKeyRequest(
                Name: "grpc-gov-dev",
                LifetimeMinutes: 60,
                Policy: new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["policies", "audit"], ["read", "write"])
                ])));
        Assert.Equal(HttpStatusCode.Created, devKeyResp.StatusCode);
        var devKey = (await devKeyResp.Content.ReadFromJsonAsync<CreateAppKeyResponse>())!;

        using var channel = GrpcChannel.ForAddress(
            _factory.Server.BaseAddress,
            new GrpcChannelOptions { HttpHandler = _factory.Server.CreateHandler() });

        var adminMeta = new Metadata { { "x-platform-admin-key", _ephemeralAdminKey } };
        var devMeta = new Metadata { { "x-api-key", devKey.PlainTextKey } };

        var cp = new AuthzControlPlane.AuthzControlPlaneClient(channel);
        var dp = new AuthzDataPlane.AuthzDataPlaneClient(channel);
        var adminGrpc = new AuthzAdmin.AuthzAdminClient(channel);

        // 1. Seed a live decision via gRPC so audit trail & What-If replay have data
        var can = await dp.CheckCanAsync(new DataPlaneCanRequest
        {
            AppId = "app_brand_dam",
            Principal = new PrincipalInput { Type = "User", Id = "alice" },
            Action = "View",
            Resource = new ResourceInput { Type = "Asset", Id = "hero-banner-q4" }
        }, adminMeta);
        Assert.True(can.Allowed);

        // 2. GetGovernanceSettings + UpdateGovernanceSettings (enable 4-Eyes)
        var initialSettings = JsonSerializer.Deserialize<AppGovernanceSettingsDto>(
            (await cp.GetGovernanceSettingsAsync(new AppScopedRequest { AppId = "app_brand_dam" }, devMeta)).PayloadJson,
            jsonOpts)!;
        Assert.False(initialSettings.RequireFourEyesApproval);

        // Non-admin developer key without policies:activate must be denied
        var deniedEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await cp.UpdateGovernanceSettingsAsync(new AppJsonRequest
            {
                AppId = "app_brand_dam",
                PayloadJson = JsonSerializer.Serialize(new UpdateAppGovernanceSettingsRequest(true), jsonOpts)
            }, devMeta));
        Assert.Equal(StatusCode.PermissionDenied, deniedEx.StatusCode);

        var enabledSettings = JsonSerializer.Deserialize<AppGovernanceSettingsDto>(
            (await cp.UpdateGovernanceSettingsAsync(new AppJsonRequest
            {
                AppId = "app_brand_dam",
                PayloadJson = JsonSerializer.Serialize(new UpdateAppGovernanceSettingsRequest(true), jsonOpts)
            }, adminMeta)).PayloadJson,
            jsonOpts)!;
        Assert.True(enabledSettings.RequireFourEyesApproval);

        // 3. Publish draft v2 via gRPC and run What-If ReplayPolicyVersion
        var v1 = JsonSerializer.Deserialize<PolicyVersionDetailDto>(
            (await cp.GetPolicyVersionAsync(new PolicyVersionRequest { AppId = "app_brand_dam", PolicyId = "default", Version = 1 }, devMeta)).PayloadJson,
            jsonOpts)!;

        var published = JsonSerializer.Deserialize<PublishedPolicyBundleResponse>(
            (await cp.PublishPolicyBundleAsync(new PolicyScopedJsonRequest
            {
                AppId = "app_brand_dam",
                PolicyId = "default",
                PayloadJson = JsonSerializer.Serialize(new PublishPolicyBundleRequest(
                    v1.Schema,
                    v1.Policies + "\n// gRPC parity draft\n",
                    "gRPC parity draft"), jsonOpts)
            }, devMeta)).PayloadJson,
            jsonOpts)!;

        var replay = JsonSerializer.Deserialize<PolicyReplayResultDto>(
            (await cp.ReplayPolicyVersionAsync(new PolicyVersionJsonRequest
            {
                AppId = "app_brand_dam",
                PolicyId = "default",
                Version = published.AssignedVersion,
                PayloadJson = JsonSerializer.Serialize(new PolicyReplayRequest(SampleSize: 50), jsonOpts)
            }, devMeta)).PayloadJson,
            jsonOpts)!;
        Assert.Equal(published.AssignedVersion, replay.CandidateVersion);
        Assert.True(replay.TotalEvaluated >= 1);

        // 4. SubmitPolicyApproval (dev key) -> ListPolicyApprovals -> ApprovePolicyApproval (admin)
        var approval1 = JsonSerializer.Deserialize<PolicyApprovalRequestDto>(
            (await cp.SubmitPolicyApprovalAsync(new PolicyVersionJsonRequest
            {
                AppId = "app_brand_dam",
                PolicyId = "default",
                Version = published.AssignedVersion,
                PayloadJson = JsonSerializer.Serialize(new CreatePolicyApprovalRequest("gRPC approval test"), jsonOpts)
            }, devMeta)).PayloadJson,
            jsonOpts)!;
        Assert.Equal("Pending", approval1.Status);

        var approvalsList = JsonSerializer.Deserialize<List<PolicyApprovalRequestDto>>(
            (await cp.ListPolicyApprovalsAsync(new AppScopedRequest { AppId = "app_brand_dam" }, devMeta)).PayloadJson,
            jsonOpts)!;
        Assert.Contains(approvalsList, a => a.ApprovalId == approval1.ApprovalId);

        var approved = JsonSerializer.Deserialize<PolicyApprovalRequestDto>(
            (await cp.ApprovePolicyApprovalAsync(new ApprovalDecisionRequest
            {
                AppId = "app_brand_dam",
                ApprovalId = approval1.ApprovalId,
                PayloadJson = JsonSerializer.Serialize(new ReviewPolicyApprovalRequest("LGTM via gRPC"), jsonOpts)
            }, adminMeta)).PayloadJson,
            jsonOpts)!;
        Assert.Equal("Approved", approved.Status);

        // 5. Submit second request and RejectPolicyApproval
        var approval2 = JsonSerializer.Deserialize<PolicyApprovalRequestDto>(
            (await cp.SubmitPolicyApprovalAsync(new PolicyVersionJsonRequest
            {
                AppId = "app_brand_dam",
                PolicyId = "default",
                Version = published.AssignedVersion,
                PayloadJson = JsonSerializer.Serialize(new CreatePolicyApprovalRequest("Second request to reject"), jsonOpts)
            }, devMeta)).PayloadJson,
            jsonOpts)!;

        var rejected = JsonSerializer.Deserialize<PolicyApprovalRequestDto>(
            (await cp.RejectPolicyApprovalAsync(new ApprovalDecisionRequest
            {
                AppId = "app_brand_dam",
                ApprovalId = approval2.ApprovalId,
                PayloadJson = JsonSerializer.Serialize(new ReviewPolicyApprovalRequest("Rejected via gRPC"), jsonOpts)
            }, adminMeta)).PayloadJson,
            jsonOpts)!;
        Assert.Equal("Rejected", rejected.Status);

        // 6. VerifyAuditChain & ExportAuditTrail (NDJSON + CSV)
        var verify = JsonSerializer.Deserialize<AuditChainVerificationDto>(
            (await cp.VerifyAuditChainAsync(new AuditVerifyRequest { AppId = "app_brand_dam", Limit = 100 }, devMeta)).PayloadJson,
            jsonOpts)!;
        Assert.True(verify.Verified);
        Assert.True(verify.CheckpointMatched);
        Assert.Equal(64, verify.ChainRootHash.Length);

        var ndjsonExport = await cp.ExportAuditTrailAsync(
            new AuditExportRequest { AppId = "app_brand_dam", Format = "ndjson", Limit = 50 }, devMeta);
        Assert.StartsWith("application/x-ndjson", ndjsonExport.ContentType);
        Assert.Contains("recordHash", ndjsonExport.Payload);

        var csvExport = await cp.ExportAuditTrailAsync(
            new AuditExportRequest { AppId = "app_brand_dam", Format = "csv", Limit = 50 }, devMeta);
        Assert.StartsWith("text/csv", csvExport.ContentType);
        Assert.StartsWith("eventId,timestampUtc,appId,", csvExport.Payload);

        // 7. AuthzAdmin.GetOtelDiagnostics
        var otel = await adminGrpc.GetOtelDiagnosticsAsync(new OtelDiagnosticsRequest { Limit = 10 }, adminMeta);
        Assert.False(string.IsNullOrWhiteSpace(otel.PayloadJson));

        // Reset 4-Eyes toggle back to default off
        await cp.UpdateGovernanceSettingsAsync(new AppJsonRequest
        {
            AppId = "app_brand_dam",
            PayloadJson = JsonSerializer.Serialize(new UpdateAppGovernanceSettingsRequest(false), jsonOpts)
        }, adminMeta);
    }
}
#endif
