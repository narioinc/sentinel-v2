using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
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
}
