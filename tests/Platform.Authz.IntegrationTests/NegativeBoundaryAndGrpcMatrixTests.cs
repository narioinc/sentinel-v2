using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Exhaustive negative, boundary, SSRF, Developer RBAC, CheckCanBatch, Permissions, and Auth tests.
/// </summary>
public sealed class NegativeBoundaryAndGrpcMatrixTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _adminKey = $"neg_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public NegativeBoundaryAndGrpcMatrixTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
        });
    }

    // =========================================================================
    // 1. OIDC SSRF Protection Matrix — Block private, loopback & cloud metadata IPs
    // =========================================================================
    [Theory]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("http://localhost:8080")]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("http://10.0.0.1/realms/internal")]
    [InlineData("http://192.168.1.1/oauth")]
    [InlineData("ftp://idp.example.com")]
    [InlineData("not-a-valid-url")]
    public async Task OidcProvider_SsrfAndInvalidIssuerUrls_AreRejected(string maliciousIssuer)
    {
        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var login = await admin.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock", "password"));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);

        var resp = await admin.PostAsJsonAsync(
            "/api/v1/org/oidc-providers",
            new UpsertOidcProviderRequest(
                ProviderId: $"ssrf_{Guid.NewGuid():N}"[..12],
                DisplayName: "SSRF Attempt",
                ProviderType: "GenericOidc",
                IssuerUrl: maliciousIssuer,
                ClientId: "client-1",
                ClientSecret: "secret-1",
                Enabled: true));

        Assert.True(
            resp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity,
            $"Expected 400/422 for '{maliciousIssuer}', got {resp.StatusCode}");
    }

    // =========================================================================
    // 2. Developer Role Assigned-App Isolation & Org-Admin Endpoint Guardrails
    // =========================================================================
    [Theory]
    [InlineData("/api/v1/apps/app_grid_telemetry/policies")]       // unassigned app -> 403
    [InlineData("/api/v1/apps/app_media_vault/entities")]          // unassigned app -> 403
    [InlineData("/api/v1/org/users")]                              // org admin only -> 403
    [InlineData("/api/v1/org/oidc-providers")]                     // org admin only -> 403
    [InlineData("/api/v1/org/audit-trail")]                        // org admin only -> 403
    [InlineData("/api/v1/admin/health/components")]                // service admin only -> 403
    public async Task DeveloperUser_IsBlockedFromUnassignedAppsAndOrgAdminEndpoints(string path)
    {
        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        Assert.Equal(HttpStatusCode.OK,
            (await admin.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock", "password"))).StatusCode);

        var devId = $"dev_{Guid.NewGuid():N}"[..12];
        var createDev = await admin.PostAsJsonAsync(
            "/api/v1/org/users",
            new CreateOrgUserRequest(
                UserId: devId,
                Email: $"{devId}@example.com",
                DisplayName: "Scoped Dev",
                Role: "Developer",
                Password: "Password123!",
                AssignedAppIds: ["app_brand_dam"]));
        Assert.Equal(HttpStatusCode.Created, createDev.StatusCode);

        using var dev = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        Assert.Equal(HttpStatusCode.OK,
            (await dev.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(devId, "Password123!"))).StatusCode);

        // Assigned app works
        var allowedResp = await dev.GetAsync("/api/v1/apps/app_brand_dam/policies");
        Assert.Equal(HttpStatusCode.OK, allowedResp.StatusCode);

        // Unassigned app / admin endpoints blocked with 403
        var blocked = await dev.GetAsync(path);
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
    }

    // =========================================================================
    // 3. Invalid Cedar Schema / Policy Compilation Fails Cleanly (400)
    // =========================================================================
    [Theory]
    [InlineData("invalid cedar schema {{{", "permit(principal, action, resource);")]
    [InlineData("namespace BrandDamApp { entity User; entity Asset; action \"View\" appliesTo { principal: [User], resource: [Asset] }; }", "this is not valid cedar syntax!!!")]
    public async Task PublishInvalidCedarBundle_Returns400_AndPreservesActiveVersion(string badSchema, string badPolicies)
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

        var resp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/default/bundles",
            new PublishPolicyBundleRequest(badSchema, badPolicies, "Broken draft"));

        Assert.True(resp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity);

        // Active version must still evaluate cleanly
        var can = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "View", new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(can!.Allowed);
    }

    // =========================================================================
    // 4. Auth & Registration Negative Matrix (Wrong password, weak password, dup)
    // =========================================================================
    [Theory]
    [InlineData("sentinelmock", "wrong-password")]
    [InlineData("nonexistent-user-xyz", "password")]
    [InlineData("", "")]
    public async Task Login_WithInvalidCredentials_Returns401(string id, string pwd)
    {
        using var client = _factory.CreateClient();
        var resp = await client.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(id, pwd));
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Register_DuplicateEmailOrWeakPassword_IsRejected()
    {
        using var client = _factory.CreateClient();

        // Weak password (< 8 chars)
        var weak = await client.PostAsJsonAsync(
            "/api/v1/auth/register",
            new BootstrapOrganizationRequest("Weak Org", "weak1", "weak1@test.io", "Weak", "short"));
        Assert.True(weak.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity);

        // Duplicate seeded user
        var dup = await client.PostAsJsonAsync(
            "/api/v1/auth/register",
            new BootstrapOrganizationRequest("Dup Org", "sentinelmock", "sentinelmock@example.com", "Dup", "Password123!"));
        Assert.True(dup.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity);
    }

    // =========================================================================
    // 5. CheckCanBatch Mixed Results & GetPermissionsOnResource Role Discovery
    // =========================================================================
    [Fact]
    public async Task CheckCanBatch_And_GetPermissions_ReturnExactPerRoleActionMatrix()
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

        // Mixed batch: alice (owner) can View + EditMetadata, CANNOT Delete hero-banner-q4
        var batchResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can-batch",
            new CanBatchRequest(
                new PrincipalCheckInputDto("User", "alice"),
                [
                    new CanBatchItemDto("c1", "View", new ResourceCheckInputDto("Asset", "hero-banner-q4")),
                    new CanBatchItemDto("c2", "EditMetadata", new ResourceCheckInputDto("Asset", "hero-banner-q4")),
                    new CanBatchItemDto("c3", "Delete", new ResourceCheckInputDto("Asset", "hero-banner-q4")),
                ]));
        Assert.Equal(HttpStatusCode.OK, batchResp.StatusCode);
        var batch = await batchResp.Content.ReadFromJsonAsync<CanBatchResponse>();
        Assert.Equal(3, batch!.Results.Count);
        Assert.True(batch.Results.Single(r => r.CorrelationId == "c1").Allowed);
        Assert.True(batch.Results.Single(r => r.CorrelationId == "c2").Allowed);
        Assert.False(batch.Results.Single(r => r.CorrelationId == "c3").Allowed);

        // GetPermissions for Viewer vs Publisher
        var viewerPerms = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/permissions",
            new PermissionsRequest(
                new PrincipalCheckInputDto("User", "perm-viewer", ["Viewer"]),
                new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<PermissionsResponse>();
        Assert.Contains("View", viewerPerms!.Permissions);
        Assert.Contains("Download", viewerPerms.Permissions);
        Assert.DoesNotContain("Delete", viewerPerms.Permissions);

        var pubPerms = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/permissions",
            new PermissionsRequest(
                new PrincipalCheckInputDto("User", "perm-pub", ["Publisher"]),
                new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<PermissionsResponse>();
        Assert.Contains("Delete", pubPerms!.Permissions);
        Assert.Contains("Publish", pubPerms.Permissions);
    }

    // =========================================================================
    // 6. ExplainDecision with DraftPolicies Dry-Run Override
    // =========================================================================
    [Fact]
    public async Task ExplainDecision_WithDraftPolicies_EvaluatesDraftWithoutAffectingLiveTraffic()
    {
        using var admin = _factory.CreateClient();
        admin.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

        var explainResp = await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/explain",
            new ExplainRequest(
                Principal: new PrincipalCheckInputDto("User", "draft-user"),
                Action: "View",
                Resource: new ResourceCheckInputDto("Asset", "hero-banner-q4"),
                DraftPolicies: "@id(\"draft-allow-all\") permit(principal, action == BrandDamApp::Action::\"View\", resource);"));
        Assert.Equal(HttpStatusCode.OK, explainResp.StatusCode);
        var explain = await explainResp.Content.ReadFromJsonAsync<ExplainResponse>();
        Assert.True(explain!.Allowed);
        Assert.Contains("draft-allow-all", explain.DeterminingPolicies);

        // Live /can for draft-user MUST still be Denied!
        var liveCan = await (await admin.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "draft-user"), "View", new ResourceCheckInputDto("Asset", "hero-banner-q4"))))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(liveCan!.Allowed);
    }

    // =========================================================================
    // 7. DAST Security Cookie & CORS Header Checks
    // =========================================================================
    [Fact]
    public async Task LoginSessionCookie_SetsHttpOnlyAndSameSite_AndUntrustedCorsOriginNotReflected()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new LoginRequest("sentinelmock", "password")),
        };
        req.Headers.Add("Origin", "https://evil-attacker.example.com");

        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        // Session cookie MUST carry HttpOnly and SameSite
        Assert.True(resp.Headers.TryGetValues("Set-Cookie", out var cookies));
        var sessionCookie = cookies!.FirstOrDefault(c => c.StartsWith("sentinel_session=", StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(sessionCookie);
        Assert.Contains("httponly", sessionCookie!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=", sessionCookie!, StringComparison.OrdinalIgnoreCase);

        // Untrusted Origin must NOT be echoed back with credentials
        if (resp.Headers.TryGetValues("Access-Control-Allow-Origin", out var acao))
        {
            Assert.DoesNotContain("https://evil-attacker.example.com", acao);
        }
    }
}
