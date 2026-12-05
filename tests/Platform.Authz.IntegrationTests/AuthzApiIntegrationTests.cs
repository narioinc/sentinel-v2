using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Infrastructure;
using Sentinel.Authz.Sdk;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class AuthzApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _ephemeralAdminKey = $"test_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public AuthzApiIntegrationTests(WebApplicationFactory<Program> factory)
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
    public async Task EndToEnd_Endpoints_TenantIsolation_And_M2m_Work()
    {
        using var adminClient = _factory.CreateClient();
        adminClient.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // 1. Health & Seeded Apps check
        var health = await adminClient.GetAsync("/healthz/ready");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);

        var apps = await adminClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.NotNull(apps);
        Assert.True(apps!.Count >= 3);

        // 2. Cross-tenant isolation check: token scoped to app_brand_dam CANNOT check or mutate app_media_vault
        using var damAppClient = _factory.CreateClient();
        damAppClient.DefaultRequestHeaders.Add("X-App-Id", "app_brand_dam");

        var crossTenantAttempt = await damAppClient.PostAsJsonAsync(
            "/api/v1/apps/app_media_vault/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "bob"),
                "ReadMetadata",
                new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.Equal(HttpStatusCode.Forbidden, crossTenantAttempt.StatusCode);

        // 3. Registered M2M caller (client_analytics_prod_02 -> ExternalApp::app_analytics_02) CAN invoke /can on app_media_vault!
        using var m2mClient = _factory.CreateClient();
        m2mClient.DefaultRequestHeaders.Add("X-OAuth-Client-Id", "client_analytics_prod_02");

        var m2mCheck = await m2mClient.PostAsJsonAsync(
            "/api/v1/apps/app_media_vault/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("ExternalApp", "app_analytics_02"),
                "ReadMetadata",
                new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.Equal(HttpStatusCode.OK, m2mCheck.StatusCode);
        var m2mBody = await m2mCheck.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(m2mBody!.Allowed);

        // ...but that same M2M caller CANNOT publish/overwrite policies on app_media_vault!
        var m2mMutateAttempt = await m2mClient.PostAsJsonAsync(
            "/api/v1/apps/app_media_vault/policy-bundles",
            new PublishPolicyBundleRequest("namespace MediaVaultApp {}", "permit(principal, action, resource);"));
        Assert.Equal(HttpStatusCode.Forbidden, m2mMutateAttempt.StatusCode);

        // 4. Stateless Playground & NL-to-Cedar endpoints return 200 OK
        var playResp = await adminClient.PostAsJsonAsync(
            "/api/v1/playground/evaluate",
            new PlaygroundEvaluateRequest(
                Namespace: "SandboxApp",
                Policies: "@id(\"r1\") permit(principal in SandboxApp::Role::\"Admin\", action, resource);",
                Schema: null,
                Principal: new PrincipalCheckInputDto("User", "u1", ["Admin"]),
                Action: "Delete",
                Resource: new ResourceCheckInputDto("Asset", "a1")));
        Assert.Equal(HttpStatusCode.OK, playResp.StatusCode);
        var playBody = await playResp.Content.ReadFromJsonAsync<PlaygroundEvaluateResponse>();
        Assert.True(playBody!.Allowed);
        Assert.NotNull(playBody.DecisionTree);

        var genResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/generate",
            new GenerateCedarRequest("Users in roles 'Viewer' and 'Curator' can 'View' and 'Publish' assets in their department."));
        Assert.Equal(HttpStatusCode.OK, genResp.StatusCode);
        var genBody = await genResp.Content.ReadFromJsonAsync<GenerateCedarResponse>();
        Assert.False(genBody!.Persisted);
        Assert.True(genBody.CompilerValidated);

        // 5. Cross-Application Audit Trail captures BOTH policy changes (Publish) AND evaluation calls (/can)
        await Task.Delay(150); // allow async audit channel worker to flush batch
        var auditTrail = await adminClient.GetFromJsonAsync<AuditTrailResponseDto>("/api/v1/admin/audit-trail");
        Assert.NotNull(auditTrail);
        Assert.True(auditTrail!.Summary.PolicyChangeCount >= 4);
        Assert.True(auditTrail.Summary.PolicyEvaluationCount >= 1);
        Assert.Contains(auditTrail.Events, e => e.Category == "PolicyChange" && e.AppId == "app_brand_dam");
        Assert.Contains(auditTrail.Events, e => e.Category == "PolicyEvaluation" && e.AppId == "app_media_vault" && e.Outcome == "Allow");

        // 6. System Health Dashboard probes Cedar engine, DB, Cache, Kafka, AI, and Audit Pipeline
        var healthDashboard = await adminClient.GetFromJsonAsync<SystemHealthDashboardDto>("/api/v1/admin/health/components");
        Assert.NotNull(healthDashboard);
        Assert.Equal("Healthy", healthDashboard!.OverallStatus);
        Assert.NotEmpty(healthDashboard.CedarLanguageVersion);
        Assert.Contains(healthDashboard.Components, c => c.Category == "Engine" && c.Status == "Healthy");
        Assert.Contains(healthDashboard.Components, c => c.Category == "Database" && c.Status == "Healthy");

        // 7. Multi-Tenant App Policies (N:1 policy sharing, Fail-Closed unregistered tenant, App-Level _app role/entity visibility)
        var damPolicies = await adminClient.GetFromJsonAsync<List<AppPolicySummaryDto>>("/api/v1/apps/app_brand_dam/policies");
        Assert.NotNull(damPolicies);
        Assert.Contains(damPolicies!, p => p.PolicyId == "default" && p.AssignedTenantCount >= 2);
        Assert.Contains(damPolicies, p => p.PolicyId == "enterprise-readonly" && p.AssignedTenantCount >= 1);

        // 7a. Unregistered tenant MUST be DENIED (fail-closed)
        var unknownTenantResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                Principal: new PrincipalCheckInputDto("User", "alice"),
                Action: "View",
                Resource: new ResourceCheckInputDto("Asset", "hero-banner-q4"),
                TenantId: "tenant_unregistered_999"));
        Assert.Equal(HttpStatusCode.OK, unknownTenantResp.StatusCode);
        var unknownTenantBody = await unknownTenantResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(unknownTenantBody!.Allowed);
        Assert.Equal("Deny", unknownTenantBody.Decision);
        Assert.Equal("tenant_unregistered_999", unknownTenantBody.TenantId);

        // 7b. App-level ("_app") role ("Editor" for alice) + entity ("hero-banner-q4") are visible across all tenants:
        // tenant_acme & tenant_globex share "default" policy (Edit ALLOWED), while tenant_bigbank uses "enterprise-readonly" (View ALLOWED, Edit DENIED)
        var acmeEditResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "EditMetadata", new ResourceCheckInputDto("Asset", "hero-banner-q4"), TenantId: "tenant_acme"));
        var acmeEdit = await acmeEditResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(acmeEdit!.Allowed);
        Assert.Equal("default", acmeEdit.PolicyId);

        var globexEditResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "EditMetadata", new ResourceCheckInputDto("Asset", "hero-banner-q4"), TenantId: "tenant_globex"));
        var globexEdit = await globexEditResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(globexEdit!.Allowed);
        Assert.Equal("default", globexEdit.PolicyId);

        var bigBankViewResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "View", new ResourceCheckInputDto("Asset", "hero-banner-q4"), TenantId: "tenant_bigbank"));
        var bigBankView = await bigBankViewResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(bigBankView!.Allowed);
        Assert.Equal("enterprise-readonly", bigBankView.PolicyId);

        var bigBankEditResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "EditMetadata", new ResourceCheckInputDto("Asset", "hero-banner-q4"), TenantId: "tenant_bigbank"));
        var bigBankEdit = await bigBankEditResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(bigBankEdit!.Allowed);
        Assert.Equal("enterprise-readonly", bigBankEdit.PolicyId);

        // 7c. Reassigning tenant_globex to "enterprise-readonly" immediately denies Edit on tenant_globex while tenant_acme stays allowed
        var reassignResp = await adminClient.PutAsJsonAsync(
            "/api/v1/apps/app_brand_dam/tenants/tenant_globex/policy",
            new AssignTenantPolicyRequest("enterprise-readonly"));
        Assert.Equal(HttpStatusCode.OK, reassignResp.StatusCode);

        var globexAfterResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "EditMetadata", new ResourceCheckInputDto("Asset", "hero-banner-q4"), TenantId: "tenant_globex"));
        var globexAfter = await globexAfterResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(globexAfter!.Allowed);
        Assert.Equal("enterprise-readonly", globexAfter.PolicyId);

        // 8. Swagger/OpenAPI and gRPC Documentation endpoints
        var openApiResp = await adminClient.GetAsync("/openapi/v1.json");
        Assert.Equal(HttpStatusCode.OK, openApiResp.StatusCode);
        var swaggerResp = await adminClient.GetAsync("/swagger/index.html");
        Assert.Equal(HttpStatusCode.OK, swaggerResp.StatusCode);
        var grpcDocsResp = await adminClient.GetAsync("/grpc-docs");
        Assert.Equal(HttpStatusCode.OK, grpcDocsResp.StatusCode);
        var grpcProtoText = await adminClient.GetStringAsync("/grpc-docs/authz.proto");
        Assert.Contains("service InternalAuthz", grpcProtoText);
    }

    [Fact]
    public async Task HierarchicalOrg_DownwardOnly_Clearance_LegalHold_And_Budget_Work()
    {
        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-App-Id", "app_global_corp_hierarchy");

        async Task<CanResponse> Can(string userId, string action, string docId)
        {
            var resp = await client.PostAsJsonAsync(
                "/api/v1/apps/app_global_corp_hierarchy/authorize/can",
                new CanRequest(new PrincipalCheckInputDto("User", userId), action, new ResourceCheckInputDto("Document", docId)));
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            return (await resp.Content.ReadFromJsonAsync<CanResponse>())!;
        }

        // Level 0 (CEO at corp_global): accesses Global HQ, EMEA, Americas, and Team-level docs
        Assert.True((await Can("ceo_elena", "View", "doc_global_strategy")).Allowed);
        Assert.True((await Can("ceo_elena", "Edit", "doc_eu_platform_spec")).Allowed);
        Assert.True((await Can("ceo_elena", "View", "doc_amer_roadmap")).Allowed);
        // Legal hold blocks Edit/Delete EVEN for the Global CEO!
        Assert.False((await Can("ceo_elena", "Edit", "doc_eu_payments_ledger")).Allowed);
        Assert.True((await Can("ceo_elena", "View", "doc_eu_payments_ledger")).Allowed);

        // Level 1 (EMEA VP at region_emea): accesses EMEA Region + Divisions + Teams below
        Assert.True((await Can("vp_marcus", "View", "doc_emea_q4_plan")).Allowed);
        Assert.True((await Can("vp_marcus", "Edit", "doc_eu_platform_spec")).Allowed); // 3 hops down via Project -> Team -> Div -> Region
        Assert.True((await Can("vp_marcus", "ApproveBudget", "doc_emea_q4_plan")).Allowed); // $250k <= $500k limit
        // DENIED anything ABOVE (corp_global) or in SIBLING region (region_amer)
        Assert.False((await Can("vp_marcus", "View", "doc_global_strategy")).Allowed);
        Assert.False((await Can("vp_marcus", "View", "doc_amer_roadmap")).Allowed);

        // Level 2 (EMEA Eng Director at div_emea_eng): accesses own division & team below
        Assert.True((await Can("dir_priya", "Edit", "doc_emea_eng_arch")).Allowed);
        Assert.True((await Can("dir_priya", "Edit", "doc_eu_platform_spec")).Allowed);
        Assert.True((await Can("dir_priya", "ApproveBudget", "doc_emea_eng_arch")).Allowed); // $80k <= $100k limit
        // DENIED above (region_emea, corp_global), DENIED sibling division (div_emea_fin), DENIED insufficient clearance (level 5 > 3)
        Assert.False((await Can("dir_priya", "View", "doc_emea_q4_plan")).Allowed);
        Assert.False((await Can("dir_priya", "View", "doc_global_strategy")).Allowed);
        Assert.False((await Can("dir_priya", "View", "doc_eu_payments_ledger")).Allowed);
        Assert.False((await Can("dir_priya", "View", "doc_emea_eng_ma_secret")).Allowed);

        // Level 3 (EU Platform Engineer at team_eu_platform): accesses ONLY own team's project doc
        Assert.True((await Can("eng_lucas", "Edit", "doc_eu_platform_spec")).Allowed);
        // DENIED everything ABOVE (div_emea_eng, region_emea, corp_global) and sibling team (team_eu_payments)
        Assert.False((await Can("eng_lucas", "View", "doc_emea_eng_arch")).Allowed);
        Assert.False((await Can("eng_lucas", "View", "doc_emea_q4_plan")).Allowed);
        Assert.False((await Can("eng_lucas", "View", "doc_global_strategy")).Allowed);
        Assert.False((await Can("eng_lucas", "View", "doc_eu_payments_ledger")).Allowed);

        // Delegated EMEA Compliance Auditor: View + ExportAudit across EMEA (even legalHold), NO Edit, NO Global HQ above
        Assert.True((await Can("auditor_sofia", "View", "doc_eu_payments_ledger")).Allowed);
        Assert.True((await Can("auditor_sofia", "ExportAudit", "doc_eu_payments_ledger")).Allowed);
        Assert.False((await Can("auditor_sofia", "Edit", "doc_eu_platform_spec")).Allowed);
        Assert.False((await Can("auditor_sofia", "View", "doc_global_strategy")).Allowed);
    }

    [Fact]
    public async Task AppApiKeys_Authenticate_And_Enforce_FineGrained_Resource_Action_Policies_And_Revocation()
    {
        using var adminClient = _factory.CreateClient();
        adminClient.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // 1. Create a scoped App API Key with fine-grained policy:
        //    Allow authorize:check, Allow policies:read, Deny tenants:*
        var createResp = await adminClient.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/api-keys",
            new CreateAppKeyRequest(
                Name: "sdk-fine-grained-test-key",
                LifetimeMinutes: 120,
                Policy: new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"]),
                    new AppKeyPolicyStatementDto("Allow", ["policies"], ["read"]),
                    new AppKeyPolicyStatementDto("Deny", ["tenants"], ["*"])
                ])));
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<CreateAppKeyResponse>();
        Assert.NotNull(created);
        Assert.StartsWith("snt_live_", created!.PlainTextKey);

        // 2. Listing keys returns metadata + policy ONLY (plaintext key is never returned again)
        var listText = await adminClient.GetStringAsync("/api/v1/apps/app_global_corp_hierarchy/api-keys");
        Assert.DoesNotContain(created.PlainTextKey, listText, StringComparison.Ordinal);
        Assert.Contains(created.Metadata.KeyId, listText, StringComparison.Ordinal);

        // 3. SDK client authenticates ONLY via X-Api-Key (no X-Platform-Admin-Key, no X-App-Id)
        using var sdkClient = _factory.CreateClient();
        sdkClient.DefaultRequestHeaders.Add("X-Api-Key", created.PlainTextKey);

        // Allowed: authorize:check on owning app
        var canResp = await sdkClient.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "ceo_elena"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy")));
        Assert.Equal(HttpStatusCode.OK, canResp.StatusCode);
        var canBody = await canResp.Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(canBody!.Allowed);

        // Allowed: policies:read on owning app
        var listPoliciesResp = await sdkClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/policies");
        Assert.Equal(HttpStatusCode.OK, listPoliciesResp.StatusCode);

        // Denied (403): policies:write is not in key policy
        var createPolicyResp = await sdkClient.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/policies",
            new CreateAppPolicyRequest("blocked-policy", "Blocked", null));
        Assert.Equal(HttpStatusCode.Forbidden, createPolicyResp.StatusCode);

        // Denied (403): tenants:read is explicitly denied
        var tenantsDeniedResp = await sdkClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/tenants");
        Assert.Equal(HttpStatusCode.Forbidden, tenantsDeniedResp.StatusCode);

        // Denied (403): authorize:explain is not granted (only authorize:check was granted)
        var explainDeniedResp = await sdkClient.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/authorize/explain",
            new ExplainRequest(new PrincipalCheckInputDto("User", "ceo_elena"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy")));
        Assert.Equal(HttpStatusCode.Forbidden, explainDeniedResp.StatusCode);

        // Denied (403): Cross-app isolation (key belongs to app_global_corp_hierarchy, NOT app_brand_dam)
        var crossAppResp = await sdkClient.GetAsync("/api/v1/apps/app_brand_dam/policies");
        Assert.Equal(HttpStatusCode.Forbidden, crossAppResp.StatusCode);

        // 4. Live policy update grants tenants:read without rotating the secret
        var updatePolicyResp = await adminClient.PutAsJsonAsync(
            $"/api/v1/apps/app_global_corp_hierarchy/api-keys/{created.Metadata.KeyId}/policy",
            new UpdateAppKeyPolicyRequest(new AppKeyPolicyDto([
                new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"]),
                new AppKeyPolicyStatementDto("Allow", ["policies", "tenants"], ["read"])
            ])));
        Assert.Equal(HttpStatusCode.OK, updatePolicyResp.StatusCode);

        var tenantsAllowedResp = await sdkClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/tenants");
        Assert.Equal(HttpStatusCode.OK, tenantsAllowedResp.StatusCode);

        // 5. Revoking the key immediately invalidates X-Api-Key (401 Unauthorized)
        var revokeResp = await adminClient.DeleteAsync(
            $"/api/v1/apps/app_global_corp_hierarchy/api-keys/{created.Metadata.KeyId}");
        Assert.Equal(HttpStatusCode.NoContent, revokeResp.StatusCode);

        var afterRevokeResp = await sdkClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/policies");
        Assert.Equal(HttpStatusCode.Unauthorized, afterRevokeResp.StatusCode);
    }

    [Fact]
    public async Task GrpcParity_AllServices_And_XApiKey_FineGrainedPolicy_Work()
    {
        using var adminHttp = _factory.CreateClient();
        adminHttp.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // Create a scoped API key via HTTP for gRPC testing
        var keyResp = await adminHttp.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/api-keys",
            new CreateAppKeyRequest(
                Name: "grpc-parity-key",
                LifetimeMinutes: 60,
                Policy: new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"]),
                    new AppKeyPolicyStatementDto("Allow", ["policies"], ["read"]),
                    new AppKeyPolicyStatementDto("Deny", ["tenants"], ["*"])
                ])));
        Assert.Equal(HttpStatusCode.Created, keyResp.StatusCode);
        var createdKey = (await keyResp.Content.ReadFromJsonAsync<CreateAppKeyResponse>())!;

        // Connect gRPC channel over TestServer HttpHandler
        using var channel = GrpcChannel.ForAddress(
            _factory.Server.BaseAddress,
            new GrpcChannelOptions { HttpHandler = _factory.Server.CreateHandler() });

        var apiKeyMeta = new Metadata { { "x-api-key", createdKey.PlainTextKey } };
        var adminMeta = new Metadata { { "x-platform-admin-key", _ephemeralAdminKey } };

        // 1. AuthzDataPlane: CheckCan + GetPermissions + ExplainDecision via x-api-key
        var dataPlane = new AuthzDataPlane.AuthzDataPlaneClient(channel);
        var canReply = await dataPlane.CheckCanAsync(new DataPlaneCanRequest
        {
            AppId = "app_global_corp_hierarchy",
            Principal = new PrincipalInput { Type = "User", Id = "ceo_elena" },
            Action = "View",
            Resource = new ResourceInput { Type = "Document", Id = "doc_global_strategy" }
        }, apiKeyMeta);
        Assert.True(canReply.Allowed);
        Assert.Equal("Allow", canReply.Decision);

        var permsReply = await dataPlane.GetPermissionsAsync(new DataPlanePermissionsRequest
        {
            AppId = "app_global_corp_hierarchy",
            Principal = new PrincipalInput { Type = "User", Id = "ceo_elena" },
            Resource = new ResourceInput { Type = "Document", Id = "doc_global_strategy" }
        }, apiKeyMeta);
        Assert.Contains("View", permsReply.AllowedActions);

        var explainReply = await dataPlane.ExplainDecisionAsync(new DataPlaneExplainRequest
        {
            AppId = "app_global_corp_hierarchy",
            Principal = new PrincipalInput { Type = "User", Id = "ceo_elena" },
            Action = "View",
            Resource = new ResourceInput { Type = "Document", Id = "doc_global_strategy" }
        }, apiKeyMeta);
        Assert.True(explainReply.Allowed);
        Assert.Contains("decisionTree", explainReply.ExplainJson, StringComparison.OrdinalIgnoreCase);

        // 2. AuthzControlPlane: policies:read allowed, tenants:read denied (PermissionDenied)
        var controlPlane = new AuthzControlPlane.AuthzControlPlaneClient(channel);
        var policiesReply = await controlPlane.ListPoliciesAsync(
            new AppScopedRequest { AppId = "app_global_corp_hierarchy" }, apiKeyMeta);
        Assert.Contains("default", policiesReply.PayloadJson);

        var deniedEx = await Assert.ThrowsAsync<RpcException>(async () =>
            await controlPlane.ListTenantsAsync(
                new AppScopedRequest { AppId = "app_global_corp_hierarchy" }, apiKeyMeta));
        Assert.Equal(StatusCode.PermissionDenied, deniedEx.StatusCode);

        // 3. AuthzAdmin: ListApps & GetSystemHealth via Platform Admin metadata
        var adminGrpc = new AuthzAdmin.AuthzAdminClient(channel);
        var appsReply = await adminGrpc.ListAppsAsync(new EmptyRpcRequest(), adminMeta);
        Assert.Contains("app_global_corp_hierarchy", appsReply.PayloadJson);

        var healthReply = await adminGrpc.GetSystemHealthAsync(new EmptyRpcRequest(), adminMeta);
        Assert.Contains("components", healthReply.PayloadJson, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(SentinelTransport.Http)]
    [InlineData(SentinelTransport.Grpc)]
    public async Task DotNetSdk_Works_Identically_Over_Http_And_Grpc_With_ApiKey(SentinelTransport transport)
    {
        using var adminSdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = _factory.Server.BaseAddress.ToString(),
            Transport = transport,
            DefaultAppId = "app_global_corp_hierarchy",
            PlatformAdminKey = _ephemeralAdminKey,
            HttpMessageHandler = _factory.Server.CreateHandler()
        });

        var createdKey = await adminSdk.ApiKeys.CreateAsync(new CreateAppKeyRequest(
            Name: $"sdk-{transport}-key",
            LifetimeMinutes: 60,
            Policy: new AppKeyPolicyDto([
                new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"]),
                new AppKeyPolicyStatementDto("Allow", ["policies"], ["read"])
            ])));
        Assert.StartsWith("snt_live_", createdKey.PlainTextKey);

        using var appSdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = _factory.Server.BaseAddress.ToString(),
            Transport = transport,
            DefaultAppId = "app_global_corp_hierarchy",
            ApiKey = createdKey.PlainTextKey,
            HttpMessageHandler = _factory.Server.CreateHandler()
        });

        var canRes = await appSdk.Authz.CanAsync(new CanRequest(
            new PrincipalCheckInputDto("User", "ceo_elena"),
            "View",
            new ResourceCheckInputDto("Document", "doc_global_strategy")));
        Assert.True(canRes.Allowed);

        var policies = await appSdk.Policies.ListAsync();
        Assert.NotEmpty(policies);

        // Tenants not permitted by key policy -> standardized SentinelForbiddenException on BOTH HTTP and gRPC!
        await Assert.ThrowsAsync<SentinelForbiddenException>(() => appSdk.Tenants.ListAsync());

        // Revoke key via admin SDK
        Assert.True(await adminSdk.ApiKeys.RevokeAsync(createdKey.Metadata.KeyId));
        await Assert.ThrowsAsync<SentinelUnauthorizedException>(() => appSdk.Policies.ListAsync());
    }

    private sealed class TestHmacCallAuthenticator : ISentinelCallAuthenticator
    {
        public const string SharedSecret = "super_secret_enterprise_hmac_signing_key_2026";
        public string SchemeName => "EnterpriseHmac";

        public Task<SentinelAuthnResult?> AuthenticateAsync(SentinelAuthnContext context, CancellationToken ct = default)
        {
            if (!context.Headers.TryGetValue("x-key-id", out var keyId) ||
                !context.Headers.TryGetValue("x-request-signature", out var sig))
                return Task.FromResult<SentinelAuthnResult?>(null);

            var expected = Convert.ToHexStringLower(
                HMACSHA256.HashData(Encoding.UTF8.GetBytes(SharedSecret), Encoding.UTF8.GetBytes($"{keyId}:{context.RouteAppId}")));

            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(sig), Encoding.ASCII.GetBytes(expected)))
                return Task.FromResult<SentinelAuthnResult?>(new SentinelAuthnResult(false, FailureReason: "Invalid HMAC signature."));

            return Task.FromResult<SentinelAuthnResult?>(new SentinelAuthnResult(
                Succeeded: true,
                PrincipalName: $"hmac:{keyId}",
                AppId: "app_global_corp_hierarchy",
                KeyId: keyId,
                CustomContext: new HashSet<string>(["authorize:check", "policies:read"], StringComparer.OrdinalIgnoreCase)));
        }
    }

    private sealed class TestCustomScopeAuthorizer : ISentinelCallAuthorizer
    {
        public Task<SentinelAuthzResult> AuthorizeAsync(SentinelAuthzContext context, CancellationToken ct = default)
        {
            if (context.Caller.CustomContext is not HashSet<string> allowedScopes)
                return Task.FromResult(new SentinelAuthzResult(false, "Missing custom scopes."));

            var permission = $"{context.Resource.Split('/')[0]}:{context.Action}";
            return Task.FromResult(allowedScopes.Contains(permission)
                ? new SentinelAuthzResult(true, $"Custom authorizer permitted {permission}.")
                : new SentinelAuthzResult(false, $"Custom authorizer denied {permission}."));
        }
    }

    [Fact]
    public async Task ByokExternalKey_And_CustomHmacAuthHooks_Work_EndToEnd_With_Sdk()
    {
        // 1. Test BYOK external API key registration & revocation via standard server
        using var adminSdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = _factory.Server.BaseAddress.ToString(),
            Transport = SentinelTransport.Http,
            DefaultAppId = "app_global_corp_hierarchy",
            PlatformAdminKey = _ephemeralAdminKey,
            HttpMessageHandler = _factory.Server.CreateHandler()
        });

        var externalKey = "kong_external_api_key_abc1234567890xyz";
        var byokMeta = await adminSdk.ApiKeys.RegisterExternalAsync(new RegisterExternalAppKeyRequest(
            Name: "kong-external-key",
            ExternalKeyOrHash: externalKey,
            IsPreHashed: false,
            ExternalKeyId: "ext_kong_01",
            LifetimeMinutes: 60,
            Scope: "AuthorizeOnly"));
        Assert.Equal("ext_kong_01", byokMeta.KeyId);

        using var byokSdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = _factory.Server.BaseAddress.ToString(),
            Transport = SentinelTransport.Http,
            DefaultAppId = "app_global_corp_hierarchy",
            ApiKey = externalKey,
            HttpMessageHandler = _factory.Server.CreateHandler()
        });

        var byokCan = await byokSdk.Authz.CanAsync(new CanRequest(
            new PrincipalCheckInputDto("User", "ceo_elena"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy")));
        Assert.True(byokCan.Allowed);
        await Assert.ThrowsAsync<SentinelForbiddenException>(() => byokSdk.Tenants.ListAsync());
        Assert.True(await adminSdk.ApiKeys.RevokeAsync("ext_kong_01"));
        await Assert.ThrowsAsync<SentinelUnauthorizedException>(() => byokSdk.Authz.CanAsync(new CanRequest(
            new PrincipalCheckInputDto("User", "ceo_elena"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy"))));

        // 2. Test custom ISentinelCallAuthenticator (HMAC x-request-signature) + ISentinelCallAuthorizer + SDK AuthHeadersProvider
        using var customFactory = _factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddSentinelCallAuthenticator<TestHmacCallAuthenticator>();
            services.AddSentinelCallAuthorizer<TestCustomScopeAuthorizer>();
        }));

        using var hmacSdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = customFactory.Server.BaseAddress.ToString(),
            Transport = SentinelTransport.Http,
            DefaultAppId = "app_global_corp_hierarchy",
            HttpMessageHandler = customFactory.Server.CreateHandler(),
            AuthHeadersProvider = (req, _) =>
            {
                var keyId = "ent_key_99";
                var sig = Convert.ToHexStringLower(HMACSHA256.HashData(
                    Encoding.UTF8.GetBytes(TestHmacCallAuthenticator.SharedSecret),
                    Encoding.UTF8.GetBytes($"{keyId}:app_global_corp_hierarchy")));
                IReadOnlyDictionary<string, string> headers = new Dictionary<string, string>
                {
                    ["x-key-id"] = keyId,
                    ["x-request-signature"] = sig
                };
                return Task.FromResult(headers);
            }
        });

        var hmacCan = await hmacSdk.Authz.CanAsync(new CanRequest(
            new PrincipalCheckInputDto("User", "ceo_elena"), "View", new ResourceCheckInputDto("Document", "doc_global_strategy")));
        Assert.True(hmacCan.Allowed);

        var hmacPolicies = await hmacSdk.Policies.ListAsync();
        Assert.NotEmpty(hmacPolicies);

        // Denied by TestCustomScopeAuthorizer (tenants:read not in allowedScopes)
        await Assert.ThrowsAsync<SentinelForbiddenException>(() => hmacSdk.Tenants.ListAsync());
    }

    [Theory]
    [InlineData(SentinelTransport.Http)]
    [InlineData(SentinelTransport.Grpc)]
    public async Task Full35OperationParity_OverHttpAndGrpc_ViaDotNetSdk(SentinelTransport transport)
    {
        var appId = $"app_full_{transport.ToString().ToLowerInvariant()}_{Guid.NewGuid():N}"[..24];
        using var sdk = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = _factory.Server.BaseAddress.ToString(),
            Transport = transport,
            DefaultAppId = appId,
            PlatformAdminKey = _ephemeralAdminKey,
            HttpMessageHandler = _factory.Server.CreateHandler()
        });

        // 1. Admin sub-client: RegisterApp, ListApps, QueryGlobalAudit, GetSystemHealth
        var regApp = await sdk.Admin.RegisterAppAsync(new RegisterAppRequest(appId, "FullNs", "Full Parity App", "desc"));
        Assert.Equal(appId, regApp.AppId);
        Assert.Contains(await sdk.Admin.ListAppsAsync(), a => a.AppId == appId);
        Assert.NotNull(await sdk.Admin.QueryGlobalAuditAsync(appId: appId, limit: 10));
        Assert.Equal("Healthy", (await sdk.Admin.GetSystemHealthAsync()).OverallStatus);

        // 2. Policies sub-client: Create, PublishBundle, List, ListVersions, GetVersion, ActivateVersion, ListActivations, Generate
        const string schema = """
            namespace FullNs {
              entity Role;
              entity User in [Role];
              entity Doc;
              action "Read", "Write" appliesTo { principal: [User], resource: [Doc] };
            }
            """;
        const string policies = """
            @id("p1")
            permit (principal in FullNs::Role::"Writer", action in [FullNs::Action::"Read", FullNs::Action::"Write"], resource);
            """;

        var pub1 = await sdk.Policies.PublishBundleAsync(new PublishPolicyBundleRequest(schema, policies, "v1"));
        Assert.Equal(1, pub1.AssignedVersion);
        var pub2 = await sdk.Policies.PublishBundleAsync(new PublishPolicyBundleRequest(schema, policies, "v2"));
        Assert.Equal(2, pub2.AssignedVersion);

        Assert.NotEmpty(await sdk.Policies.ListAsync());
        Assert.Equal(2, (await sdk.Policies.ListVersionsAsync()).Count);
        Assert.Equal(1, (await sdk.Policies.GetVersionAsync(1)).Version);
        var act = await sdk.Policies.ActivateVersionAsync(1, new ActivateVersionRequest("Rollback to v1"));
        Assert.Equal(1, act.ActiveVersion);
        Assert.NotEmpty(await sdk.Policies.ListActivationsAsync("default"));

        var createdProfile = await sdk.Policies.CreateAsync(new CreateAppPolicyRequest("strict-profile", "Strict", null));
        Assert.Equal("strict-profile", createdProfile.PolicyId);
        await sdk.Policies.PublishBundleAsync(new PublishPolicyBundleRequest(schema, policies, "strict-v1"), "strict-profile");

        var genPolicy = await sdk.Policies.GenerateAsync(new GenerateCedarRequest("Allow Writer to Write Doc"));
        Assert.Contains("permit", genPolicy.GeneratedPolicies);

        // 3. Tenants sub-client: Register, List, AssignPolicy
        var tenant = await sdk.Tenants.RegisterAsync(new RegisterAppTenantRequest("tenant-1", "Tenant One", "strict-profile"));
        Assert.Equal("strict-profile", tenant.AssignedPolicyId);
        Assert.NotEmpty(await sdk.Tenants.ListAsync());
        var reassigned = await sdk.Tenants.AssignPolicyAsync("tenant-1", new AssignTenantPolicyRequest("default"));
        Assert.Equal("default", reassigned.AssignedPolicyId);

        // 4. Entities sub-client: Sync, List, RegisterServicePrincipal, ListM2mClients
        var synced = await sdk.Entities.SyncAsync(new SyncEntitiesRequest([new EntityInputDto("Doc", "d1")]));
        Assert.Equal(1, synced.UpsertedCount);
        Assert.NotEmpty(await sdk.Entities.ListAsync("Doc"));
        var sp = await sdk.Entities.RegisterServicePrincipalAsync(new RegisterServicePrincipalRequest("ServicePrincipal", "svc_bot", "client-bot", ["Writer"]));
        Assert.Equal("svc_bot", sp.PrincipalId);
        Assert.NotEmpty(await sdk.Entities.ListM2mClientsAsync());

        // 5. Roles sub-client: GrantPermanent, GrantTemporary, ListGrants, RevokeGrant
        var perm = await sdk.Roles.GrantPermanentAsync("User", "alice", new GrantRoleRequest("Writer"));
        var temp = await sdk.Roles.GrantTemporaryAsync("User", "bob", new GrantTemporaryRoleRequest("Writer", 30, "JIT"));
        Assert.Equal(3, (await sdk.Roles.ListGrantsAsync()).Count);
        Assert.True(await sdk.Roles.RevokeGrantAsync("User", "bob", temp.GrantId));

        // 6. Data Plane sub-client: Can, CanBatch, Permissions, Explain
        var can = await sdk.Authz.CanAsync(new CanRequest(new PrincipalCheckInputDto("User", "alice"), "Write", new ResourceCheckInputDto("Doc", "d1")));
        Assert.True(can.Allowed);
        var batch = await sdk.Authz.CanBatchAsync(new CanBatchRequest(new PrincipalCheckInputDto("User", "alice"), [new CanBatchItemDto("c1", "Read", new ResourceCheckInputDto("Doc", "d1"))]));
        Assert.True(batch.Results[0].Allowed);
        var perms = await sdk.Authz.PermissionsAsync(new PermissionsRequest(new PrincipalCheckInputDto("User", "alice"), new ResourceCheckInputDto("Doc", "d1")));
        Assert.Contains("Write", perms.Permissions);
        var explain = await sdk.Authz.ExplainAsync(new ExplainRequest(new PrincipalCheckInputDto("User", "alice"), "Write", new ResourceCheckInputDto("Doc", "d1")));
        Assert.True(explain.Allowed);

        // 7. Audit sub-client: QueryApp
        Assert.NotNull(await sdk.Audit.QueryAppAsync(limit: 20));

        // 8. ApiKeys sub-client: Create, RegisterExternal, List, UpdatePolicy, Revoke
        var createdKey = await sdk.ApiKeys.CreateAsync(new CreateAppKeyRequest("k1", 60, "ReadOnly"));
        var extKey = await sdk.ApiKeys.RegisterExternalAsync(new RegisterExternalAppKeyRequest("k2", "external_token_1234567890_abcdef", false, null, 60, "AuthorizeOnly"));
        Assert.True((await sdk.ApiKeys.ListAsync()).Count >= 2);
        var updatedKey = await sdk.ApiKeys.UpdatePolicyAsync(createdKey.Metadata.KeyId, new UpdateAppKeyPolicyRequest(new AppKeyPolicyDto([new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"])])));
        Assert.Equal("Custom", updatedKey.Scope);
        Assert.True(await sdk.ApiKeys.RevokeAsync(createdKey.Metadata.KeyId));
        Assert.True(await sdk.ApiKeys.RevokeAsync(extKey.KeyId));

        // 9. Playground sub-client: Evaluate & Generate
        var pgEval = await sdk.Playground.EvaluateAsync(new PlaygroundEvaluateRequest(
            Namespace: "FullNs", Policies: policies, Schema: schema,
            Principal: new PrincipalCheckInputDto("User", "alice", Roles: ["Writer"]), Action: "Write", Resource: new ResourceCheckInputDto("Doc", "d1")));
        Assert.True(pgEval.Allowed);
        var pgGen = await sdk.Playground.GenerateAsync(new PlaygroundGenerateRequest("FullNs", "Allow Writer to Write Doc"));
        Assert.Contains("namespace", pgGen.GeneratedSchema);

        // 10. Standardized error mapping: NotFound & Validation
        await Assert.ThrowsAsync<SentinelNotFoundException>(() => sdk.Policies.GetVersionAsync(999));
        await Assert.ThrowsAsync<SentinelValidationException>(() => sdk.ApiKeys.CreateAsync(new CreateAppKeyRequest("", 60)));
    }

    [Fact]
    public async Task OrgBootstrap_AdminAndDeveloper_SentinelAccessPolicies_2fa_And_PlaygroundAuth_Work()
    {
        // Use isolated WebApplicationFactory so bootstrap starts fresh
        using var isolated = _factory.WithWebHostBuilder(b => b.UseSetting("Auth:SessionSigningKey", "integration-test-session-signing-key-32!"));

        // 1. Anonymous Playground call is rejected (401)
        using var anon = isolated.CreateClient();
        var anonPg = await anon.PostAsJsonAsync("/api/v1/playground/evaluate", new PlaygroundEvaluateRequest(
            "Demo", "permit(principal, action, resource);", null,
            new PrincipalCheckInputDto("User", "u"), "View", new ResourceCheckInputDto("Doc", "d")));
        Assert.Equal(HttpStatusCode.Unauthorized, anonPg.StatusCode);

        // 2. Seeded sentinelmock user signs in and owns the 4 sample apps
        var mockLoginResp = await anon.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock@example.com", "password"));
        Assert.Equal(HttpStatusCode.OK, mockLoginResp.StatusCode);
        var mockLogin = (await mockLoginResp.Content.ReadFromJsonAsync<LoginResponse>())!;
        Assert.True(mockLogin.Authenticated);
        Assert.Equal("Admin", mockLogin.User!.Role);
        Assert.Equal("sentinelmock", mockLogin.User.OrgName);

        using var adminClient = isolated.CreateClient();
        adminClient.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", mockLogin.AccessToken);

        var mockApps = await adminClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.True(mockApps!.Count >= 3);
        Assert.Contains(mockApps, a => a.AppId == "app_global_corp_hierarchy");

        // 2b. A brand-new user registering a separate org ("myorg") starts with 0 apps and cannot access sentinelmock's apps
        var regResp = await anon.PostAsJsonAsync("/api/v1/auth/register", new BootstrapOrganizationRequest(
            "myorg", "myorg_admin", "owner@myorg.dev", "MyOrg Owner", "MyOrgPass!2026"));
        Assert.Equal(HttpStatusCode.Created, regResp.StatusCode);
        var reg = (await regResp.Content.ReadFromJsonAsync<LoginResponse>())!;
        Assert.True(reg.Authenticated);
        Assert.Equal("myorg", reg.User!.OrgName);

        using var myOrgClient = isolated.CreateClient();
        myOrgClient.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", reg.AccessToken);
        var myOrgApps = await myOrgClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.Empty(myOrgApps!);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.GetAsync("/api/v1/apps/app_brand_dam/policies")).StatusCode);

        // Org-scoped audit trail returns 0 events for a new org and blocks cross-org appId queries
        var myOrgAudit = await myOrgClient.GetFromJsonAsync<AuditTrailResponseDto>("/api/v1/org/audit-trail");
        Assert.Empty(myOrgAudit!.Events);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.GetAsync("/api/v1/org/audit-trail?appId=app_brand_dam")).StatusCode);

        // Cross-org mutation defenses: myorg Admin CANNOT modify sentinelmock's users, reset their 2FA,
        // assign sentinelmock's apps, or delete/overwrite sentinelmock's access policies
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.PutAsJsonAsync("/api/v1/org/users/sentinelmock", new UpdateOrgUserRequest(DisplayName: "Hijacked"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.PostAsync("/api/v1/org/users/sentinelmock/reset-2fa", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.PostAsJsonAsync("/api/v1/org/users", new CreateOrgUserRequest(
            "myorg_dev", "dev@myorg.dev", "MyOrg Dev", "Developer", "DevPass!2026", AssignedAppIds: ["app_brand_dam"]))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.DeleteAsync("/api/v1/org/access-policies/org_sentinelmock:default-policy-developer")).StatusCode);

        // System health & OpenTelemetry diagnostics are restricted to Sentinel service admins (403 for end-user org admins)
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.GetAsync("/api/v1/admin/health/components")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await myOrgClient.GetAsync("/api/v1/admin/telemetry/otel")).StatusCode);

        // Service admin (X-Platform-Admin-Key) CAN access OpenTelemetry diagnostics (disabled by default with docs path)
        using var serviceAdminClient = isolated.CreateClient();
        serviceAdminClient.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);
        var otelResp = await serviceAdminClient.GetAsync("/api/v1/admin/telemetry/otel");
        Assert.Equal(HttpStatusCode.OK, otelResp.StatusCode);
        var otel = await otelResp.Content.ReadFromJsonAsync<OtelDiagnosticsResponseDto>();
        Assert.NotNull(otel);
        Assert.False(otel!.Enabled);
        Assert.Contains("ops-opentelemetry-jaeger", otel.DocsPath);
        Assert.Equal("sentinel-authz-api", otel.ServiceName);

        // Creating an app under myorg makes it visible ONLY to myorg (not sentinelmock)
        var createMyApp = await myOrgClient.PostAsJsonAsync("/api/v1/admin/apps", new RegisterAppRequest("app_myorg_crm", "MyOrgCrm", "MyOrg CRM"));
        Assert.Equal(HttpStatusCode.Created, createMyApp.StatusCode);
        var myOrgAppsAfter = await myOrgClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.Single(myOrgAppsAfter!);
        Assert.Equal("app_myorg_crm", myOrgAppsAfter![0].AppId);
        var mockAppsAfter = await adminClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.DoesNotContain(mockAppsAfter!, a => a.AppId == "app_myorg_crm");

        // 3. Admin creates a custom Sentinel Access Policy granting policies + tenants:read, denying keys
        var apResp = await adminClient.PostAsJsonAsync("/api/v1/org/access-policies", new UpsertSentinelAccessPolicyRequest(
            "policy-and-tenants",
            "Policy & Tenant Developer",
            "Can manage/activate policies, view tenants, and use Playground",
            new AppKeyPolicyDto([
                new AppKeyPolicyStatementDto("Allow", ["policies"], ["read", "write", "activate", "generate"]),
                new AppKeyPolicyStatementDto("Allow", ["tenants"], ["read"]),
                new AppKeyPolicyStatementDto("Allow", ["playground"], ["*"]),
                new AppKeyPolicyStatementDto("Deny", ["keys"], ["*"])
            ])));
        Assert.Equal(HttpStatusCode.Created, apResp.StatusCode);

        // 4. Admin onboards a Developer scoped ONLY to app_global_corp_hierarchy with that Access Policy
        var createDevResp = await adminClient.PostAsJsonAsync("/api/v1/org/users", new CreateOrgUserRequest(
            UserId: "dev_maya",
            Email: "maya@sentinel.dev",
            DisplayName: "Maya Dev",
            Role: "Developer",
            Password: "DevPassword!2026",
            AssignedAppIds: ["app_global_corp_hierarchy"],
            AssignedAccessPolicyIds: ["policy-and-tenants"]));
        Assert.Equal(HttpStatusCode.Created, createDevResp.StatusCode);

        // 5. Developer signs in with Email + Password
        var devLoginResp = await anon.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("maya@sentinel.dev", "DevPassword!2026"));
        Assert.Equal(HttpStatusCode.OK, devLoginResp.StatusCode);
        var devLogin = (await devLoginResp.Content.ReadFromJsonAsync<LoginResponse>())!;
        Assert.True(devLogin.Authenticated);
        Assert.Equal("Developer", devLogin.User!.Role);

        using var devClient = isolated.CreateClient();
        devClient.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", devLogin.AccessToken);

        // 6. Developer sees ONLY their assigned app in /api/v1/admin/apps
        var devApps = await devClient.GetFromJsonAsync<List<AppSummaryDto>>("/api/v1/admin/apps");
        Assert.Single(devApps!);
        Assert.Equal("app_global_corp_hierarchy", devApps![0].AppId);

        // 7. Developer CAN activate/rollback policies & read tenants on their assigned app
        var activateResp = await devClient.PostAsJsonAsync(
            "/api/v1/apps/app_global_corp_hierarchy/policies/default/versions/1/activate",
            new ActivateVersionRequest("Dev rollback test"));
        Assert.Equal(HttpStatusCode.OK, activateResp.StatusCode);

        var tenantsResp = await devClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/tenants");
        Assert.Equal(HttpStatusCode.OK, tenantsResp.StatusCode);

        // 8. Developer is DENIED (403) on keys (by Access Policy), on unassigned app_brand_dam, and on /api/v1/org/*
        Assert.Equal(HttpStatusCode.Forbidden, (await devClient.GetAsync("/api/v1/apps/app_global_corp_hierarchy/api-keys")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await devClient.GetAsync("/api/v1/apps/app_brand_dam/policies")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await devClient.GetAsync("/api/v1/org/users")).StatusCode);

        // 9. Developer CAN use Policy Playground (allowed by playground:* in Access Policy)
        var devPg = await devClient.PostAsJsonAsync("/api/v1/playground/evaluate", new PlaygroundEvaluateRequest(
            "Demo", "permit(principal, action, resource);", null,
            new PrincipalCheckInputDto("User", "u"), "View", new ResourceCheckInputDto("Doc", "d")));
        Assert.Equal(HttpStatusCode.OK, devPg.StatusCode);
    }
}
