using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class SecurityAndIsolationMatrixTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _ephemeralAdminKey = $"sec_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public SecurityAndIsolationMatrixTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _ephemeralAdminKey);
        });
    }

    // =========================================================================
    // 1. Cross-Org Isolation Matrix: Org B Admin MUST receive 403 on EVERY
    //    endpoint targeting Org A's app (`app_brand_dam`)!
    // =========================================================================
    [Theory]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/policies")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/policies/default/versions")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/policies/default/versions/2")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/tenants")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/entities")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/role-grants")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/api-keys")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/audit-trail")]
#if SENTINEL_ENTERPRISE
    [InlineData("GET", "/api/v1/apps/app_brand_dam/audit-trail/verify")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/governance/settings")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/approval-requests")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/scim/v2/Users")]
    [InlineData("GET", "/api/v1/apps/app_brand_dam/scim/v2/Groups")]
#endif
    public async Task CrossOrg_OrgBAdmin_IsBlockedWith403_OnAllOrgAEndpoints(string method, string path)
    {
        using var orgB = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var suffix = Guid.NewGuid().ToString("N")[..8];
        var reg = await orgB.PostAsJsonAsync(
            "/api/v1/auth/register",
            new BootstrapOrganizationRequest($"Org B {suffix}", $"orgb_{suffix}", $"orgb_{suffix}@other.io", "Org B Admin", "Password123!"));
        Assert.Equal(HttpStatusCode.Created, reg.StatusCode);

        var req = new HttpRequestMessage(new HttpMethod(method), path);
        var resp = await orgB.SendAsync(req);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    // =========================================================================
    // 2. Service-Admin-Only Telemetry & Health Guardrails (Org Admin -> 403)
    // =========================================================================
    [Theory]
    [InlineData("/api/v1/admin/health/components")]
    [InlineData("/api/v1/admin/telemetry/otel")]
    public async Task EndUserOrgAdmin_IsBlockedWith403_FromServiceOperatorEndpoints(string path)
    {
        using var orgAdmin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var login = await orgAdmin.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("sentinelmock", "password"));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);

        var resp = await orgAdmin.GetAsync(path);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
    }

    // =========================================================================
    // 3. Scoped App API Key Least-Privilege Enforcement Matrix
    // =========================================================================
    [Theory]
    [InlineData("/api/v1/apps/app_brand_dam/policies")]
    [InlineData("/api/v1/apps/app_brand_dam/entities")]
    [InlineData("/api/v1/apps/app_brand_dam/api-keys")]
    [InlineData("/api/v1/apps/app_brand_dam/audit-trail")]
#if SENTINEL_ENTERPRISE
    [InlineData("/api/v1/apps/app_brand_dam/governance/settings")]
    [InlineData("/api/v1/apps/app_brand_dam/scim/v2/Users")]
#endif
    public async Task AuthorizeOnlyApiKey_IsBlockedWith403_OnControlPlaneAndGovernanceEndpoints(string path)
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        var keyResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/api-keys",
            new CreateAppKeyRequest(
                Name: $"check-only-{Guid.NewGuid():N}"[..20],
                Policy: new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"])
                ])));
        Assert.Equal(HttpStatusCode.Created, keyResp.StatusCode);
        var created = await keyResp.Content.ReadFromJsonAsync<CreateAppKeyResponse>();
        Assert.NotNull(created);

        using var keyClient = _factory.CreateClient();
        keyClient.DefaultRequestHeaders.Add("X-API-Key", created!.PlainTextKey);

        // Allowed on /authorize/can
        var canResp = await keyClient.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "alice"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4")));
        Assert.Equal(HttpStatusCode.OK, canResp.StatusCode);

        // Forbidden on control plane / governance / SCIM
        var blocked = await keyClient.GetAsync(path);
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
    }

    // =========================================================================
    // 4. Unregistered & Suspended Sub-Tenant Fail-Closed Enforcement
    // =========================================================================
    [Fact]
    public async Task SubTenant_UnregisteredAndSuspended_FailClosedImmediately()
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _ephemeralAdminKey);

        // Unregistered tenant -> fail-closed Deny
        var unreg = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "alice"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"),
                TenantId: "tenant_does_not_exist")))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(unreg!.Allowed);

        // Register active tenant -> Allow
        var tid = $"t_sec_{Guid.NewGuid():N}"[..14];
        var regResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/tenants",
            new RegisterAppTenantRequest(tid, "Security Test Tenant", "default"));
        Assert.Equal(HttpStatusCode.Created, regResp.StatusCode);

        var activeCan = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "alice"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"),
                TenantId: tid)))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(activeCan!.Allowed);

        // Suspend tenant -> fail-closed Deny immediately!
        var suspendResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/tenants/{tid}/policy",
            new AssignTenantPolicyRequest("default", Status: "Suspended"));
        Assert.Equal(HttpStatusCode.OK, suspendResp.StatusCode);

        var suspendedCan = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(
                new PrincipalCheckInputDto("User", "alice"),
                "View",
                new ResourceCheckInputDto("Asset", "hero-banner-q4"),
                TenantId: tid)))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(suspendedCan!.Allowed);
    }

    // =========================================================================
    // 5. Unauthenticated & Invalid Key Rejections (401)
    // =========================================================================
    [Theory]
    [InlineData("/api/v1/admin/apps")]
    [InlineData("/api/v1/org/audit-trail")]
    [InlineData("/api/v1/apps/app_brand_dam/policies")]
#if SENTINEL_ENTERPRISE
    [InlineData("/api/v1/apps/app_brand_dam/governance/settings")]
    [InlineData("/api/v1/apps/app_brand_dam/scim/v2/Users")]
#endif
    public async Task UnauthenticatedRequests_AreRejectedWith401(string path)
    {
        using var anon = _factory.CreateClient();
        var resp = await anon.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }
}
