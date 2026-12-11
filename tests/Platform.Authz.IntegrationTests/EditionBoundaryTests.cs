using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Xunit;
#if SENTINEL_ENTERPRISE
using Platform.Authz.Enterprise.Licensing;
#endif

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Verifies the compile-time and runtime Open Core (OSS vs Enterprise) boundary.
/// Runs in BOTH `-p:SentinelEdition=oss` and `-p:SentinelEdition=ee` builds.
/// </summary>
public sealed class EditionBoundaryTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _adminKey = $"ed_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public EditionBoundaryTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
        });
    }

#if !SENTINEL_ENTERPRISE
    [Fact]
    public async Task OssBuild_ExcludesEnterpriseAssembly_AndDisablesEnterpriseEndpoints()
    {
        // 1. Compile-time proof: Platform.Authz.Api MUST NOT reference Platform.Authz.Enterprise in OSS builds
        var apiReferencedAssemblies = typeof(Program).Assembly.GetReferencedAssemblies();
        Assert.DoesNotContain(apiReferencedAssemblies, a => a.Name == "Platform.Authz.Enterprise");

        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

        // 2. /api/v1/system/capabilities reports OSS with zero enterprise features
        var caps = await client.GetFromJsonAsync<SystemCapabilitiesDto>("/api/v1/system/capabilities");
        Assert.NotNull(caps);
        Assert.Equal(SentinelEditions.Oss, caps!.Edition);
        Assert.Equal("oss", caps.LicenseStatus);
        Assert.Empty(caps.Features);

        // 3. Enterprise-only HTTP endpoints are NOT mapped in OSS (404 NotFound)
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/org/saml-providers")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/governance/settings")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/approval-requests")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/audit-trail/verify")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/scim/v2/Users")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/enterprise/access-reviews")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/enterprise/break-glass")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/enterprise/webhooks")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/apps/app_brand_dam/enterprise/promotions/pipeline")).StatusCode);

        // 4. Core OSS functionality works 100% (PDP + Control Plane direct policy activation)
        var canResp = await client.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can",
            new CanRequest(new PrincipalCheckInputDto("User", "alice"), "View", new ResourceCheckInputDto("Asset", "hero-banner-q4")));
        Assert.Equal(HttpStatusCode.OK, canResp.StatusCode);

        var appsResp = await client.GetAsync("/api/v1/admin/apps");
        Assert.Equal(HttpStatusCode.OK, appsResp.StatusCode);
    }
#endif

#if SENTINEL_ENTERPRISE
    [Fact]
    public async Task EnterpriseBuild_ReportsEnterpriseCapabilities_AndEnforcesSignedLicenses()
    {
        // 1. Default evaluation mode enables all 5 Enterprise features
        using (var evalClient = _factory.CreateClient())
        {
            var caps = await evalClient.GetFromJsonAsync<SystemCapabilitiesDto>("/api/v1/system/capabilities");
            Assert.NotNull(caps);
            Assert.Equal(SentinelEditions.Enterprise, caps!.Edition);
            Assert.Equal("evaluation", caps.LicenseStatus);
            Assert.Contains(SentinelFeatures.SamlSso, caps.Features);
            Assert.Contains(SentinelFeatures.FourEyesApproval, caps.Features);
            Assert.Contains(SentinelFeatures.AuditReplay, caps.Features);
            Assert.Contains(SentinelFeatures.AuditHashChain, caps.Features);
            Assert.Contains(SentinelFeatures.ScimProvisioning, caps.Features);
        }

        // 2. Valid signed license key enables ONLY the licensed subset of features
        var validKey = EnterpriseEditionInfo.IssueSignedLicenseKey(new SentinelLicensePayload(
            Org: "Acme Global Bank",
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddDays(30),
            Features: [SentinelFeatures.SamlSso, SentinelFeatures.FourEyesApproval]));

        await using (var licensedFactory = _factory.WithWebHostBuilder(b =>
            b.UseSetting("Enterprise:LicenseKey", validKey)))
        {
            using var client = licensedFactory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

            var caps = await client.GetFromJsonAsync<SystemCapabilitiesDto>("/api/v1/system/capabilities");
            Assert.Equal("valid", caps!.LicenseStatus);
            Assert.Equal("Acme Global Bank", caps.LicensedOrg);
            Assert.Equal(2, caps.Features.Count);

            // Licensed feature works
            var samlList = await client.GetAsync("/api/v1/org/saml-providers");
            Assert.Equal(HttpStatusCode.OK, samlList.StatusCode);

            // Unlicensed feature (SCIM) fails closed with 402 Payment Required
            var scimResp = await client.GetAsync("/api/v1/apps/app_brand_dam/scim/v2/Users");
            Assert.Equal(HttpStatusCode.PaymentRequired, scimResp.StatusCode);
        }

        // 3. Expired license key fails closed on all Enterprise endpoints (402 Payment Required)
        var expiredKey = EnterpriseEditionInfo.IssueSignedLicenseKey(new SentinelLicensePayload(
            Org: "Expired Corp",
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(-5),
            Features: SentinelFeatures.AllEnterprise));

        await using (var expiredFactory = _factory.WithWebHostBuilder(b =>
            b.UseSetting("Enterprise:LicenseKey", expiredKey)))
        {
            using var client = expiredFactory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);

            var caps = await client.GetFromJsonAsync<SystemCapabilitiesDto>("/api/v1/system/capabilities");
            Assert.Equal("expired", caps!.LicenseStatus);
            Assert.Empty(caps.Features);

            var govResp = await client.PutAsJsonAsync(
                "/api/v1/apps/app_brand_dam/governance/settings",
                new UpdateAppGovernanceSettingsRequest(true));
            Assert.Equal(HttpStatusCode.PaymentRequired, govResp.StatusCode);
        }

        // 4. Tampered license key fails closed with "invalid"
        await using (var tamperedFactory = _factory.WithWebHostBuilder(b =>
            b.UseSetting("Enterprise:LicenseKey", validKey + "tampered")))
        {
            using var client = tamperedFactory.CreateClient();
            var caps = await client.GetFromJsonAsync<SystemCapabilitiesDto>("/api/v1/system/capabilities");
            Assert.Equal("invalid", caps!.LicenseStatus);
            Assert.Empty(caps.Features);
        }
    }
#endif
}
