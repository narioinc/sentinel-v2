using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class AuthzApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public AuthzApiIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task EndToEnd_Endpoints_TenantIsolation_And_M2m_Work()
    {
        using var adminClient = _factory.CreateClient();
        adminClient.DefaultRequestHeaders.Add("X-Platform-Admin-Key", "dev-platform-admin-key");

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
    }
}
