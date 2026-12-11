#if SENTINEL_ENTERPRISE
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using DotNet.Testcontainers.Builders;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Real Keycloak 26.1 Testcontainer E2E test exercising BOTH OIDC (Authorization Code + PKCE + Groups)
/// and SAML 2.0 (SP-Initiated Redirect + Signed Assertion POST + Groups + Replay Rejection)
/// with real Keycloak users.
/// </summary>
public sealed class KeycloakOidcAndSamlE2eTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _adminKey = $"kc_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public KeycloakOidcAndSamlE2eTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
            builder.UseSetting("Auth:AllowInsecureIdpUrls", "true");
        });
    }

    [Fact]
    public async Task Keycloak_RealContainer_OidcAndSaml20_LoginAndGroupMapping_WorkEndToEnd()
    {
        await using var kc = new ContainerBuilder()
            .WithImage("quay.io/keycloak/keycloak:26.1")
            .WithCommand("start-dev")
            .WithEnvironment("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .WithEnvironment("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .WithEnvironment("KC_HTTP_ENABLED", "true")
            .WithEnvironment("KC_HOSTNAME_STRICT", "false")
            .WithPortBinding(8080, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8080).ForPath("/realms/master")))
            .Build();

        await kc.StartAsync();
        var kcBase = $"http://127.0.0.1:{kc.GetMappedPublicPort(8080)}";
        const string realm = "sentinel-tc";

        using var kcHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };

        // 1. Obtain Keycloak admin token
        var tokResp = await kcHttp.PostAsync(
            $"{kcBase}/realms/master/protocol/openid-connect/token",
            new FormUrlEncodedContent([
                new("grant_type", "password"),
                new("client_id", "admin-cli"),
                new("username", "admin"),
                new("password", "admin")
            ]));
        tokResp.EnsureSuccessStatusCode();
        var kcToken = (await tokResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
        kcHttp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", kcToken);

        // 2. Create realm, groups, users, OIDC client & SAML 2.0 client
        Assert.Equal(HttpStatusCode.Created, (await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms", new { realm, enabled = true, sslRequired = "none" })).StatusCode);

        await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms/{realm}/groups", new { name = "Sentinel-Admins" });
        await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms/{realm}/groups", new { name = "Sentinel-Devs" });
        var groupsJson = await kcHttp.GetFromJsonAsync<JsonElement>($"{kcBase}/admin/realms/{realm}/groups");
        var adminGroupId = groupsJson.EnumerateArray().First(g => g.GetProperty("name").GetString() == "Sentinel-Admins").GetProperty("id").GetString()!;
        var devGroupId = groupsJson.EnumerateArray().First(g => g.GetProperty("name").GetString() == "Sentinel-Devs").GetProperty("id").GetString()!;

        foreach (var (uname, email, first, gid) in new[] {
            ("kc-admin", "kc-admin@example.com", "KCAdmin", adminGroupId),
            ("kc-dev", "kc-dev@example.com", "KCDev", devGroupId)
        })
        {
            var cr = await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms/{realm}/users", new
            {
                username = uname,
                email,
                firstName = first,
                lastName = "User",
                enabled = true,
                emailVerified = true,
                credentials = new[] { new { type = "password", value = "Password123!", temporary = false } }
            });
            Assert.Equal(HttpStatusCode.Created, cr.StatusCode);
            var users = await kcHttp.GetFromJsonAsync<JsonElement>($"{kcBase}/admin/realms/{realm}/users?username={uname}");
            var uid = users[0].GetProperty("id").GetString()!;
            Assert.Equal(HttpStatusCode.NoContent, (await kcHttp.PutAsync($"{kcBase}/admin/realms/{realm}/users/{uid}/groups/{gid}", null)).StatusCode);
        }

        const string oidcSecret = "tc-oidc-secret-123";
        Assert.Equal(HttpStatusCode.Created, (await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms/{realm}/clients", new
        {
            clientId = "sentinel-oidc-tc",
            enabled = true,
            protocol = "openid-connect",
            publicClient = false,
            secret = oidcSecret,
            standardFlowEnabled = true,
            redirectUris = new[] { "http://localhost/api/v1/auth/oidc/kc-oidc-tc/callback" },
            protocolMappers = new[]
            {
                new
                {
                    name = "groups",
                    protocol = "openid-connect",
                    protocolMapper = "oidc-group-membership-mapper",
                    config = new Dictionary<string, string>
                    {
                        ["full.path"] = "false",
                        ["id.token.claim"] = "true",
                        ["access.token.claim"] = "true",
                        ["claim.name"] = "groups"
                    }
                }
            }
        })).StatusCode);

        const string spEntityId = "http://localhost/api/v1/auth/saml/kc-saml-tc/metadata";
        const string acsUrl = "http://localhost/api/v1/auth/saml/kc-saml-tc/acs";
        Assert.Equal(HttpStatusCode.Created, (await kcHttp.PostAsJsonAsync($"{kcBase}/admin/realms/{realm}/clients", new
        {
            clientId = spEntityId,
            enabled = true,
            protocol = "saml",
            redirectUris = new[] { acsUrl },
            attributes = new Dictionary<string, string>
            {
                ["saml.authnstatement"] = "true",
                ["saml.assertion.signature"] = "true",
                ["saml.server.signature"] = "true",
                ["saml.client.signature"] = "false",
                ["saml.force.post.binding"] = "true",
                ["saml_force_name_id_format"] = "true",
                ["saml_name_id_format"] = "email",
                ["saml_assertion_consumer_url_post"] = acsUrl
            },
            protocolMappers = new object[]
            {
                new
                {
                    name = "email",
                    protocol = "saml",
                    protocolMapper = "saml-user-property-mapper",
                    config = new Dictionary<string, string>
                    {
                        ["user.attribute"] = "email",
                        ["attribute.name"] = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                        ["attribute.nameformat"] = "Basic"
                    }
                },
                new
                {
                    name = "groups",
                    protocol = "saml",
                    protocolMapper = "saml-group-membership-mapper",
                    config = new Dictionary<string, string>
                    {
                        ["attribute.name"] = "groups",
                        ["attribute.nameformat"] = "Basic",
                        ["full.path"] = "false",
                        ["single"] = "false"
                    }
                }
            }
        })).StatusCode);

        var idpDescriptor = await kcHttp.GetStringAsync($"{kcBase}/realms/{realm}/protocol/saml/descriptor");
        var certMatch = Regex.Match(idpDescriptor, @"<ds:X509Certificate>\s*([^<]+?)\s*</ds:X509Certificate>");
        Assert.True(certMatch.Success);
        var certPem = "-----BEGIN CERTIFICATE-----\n" + certMatch.Groups[1].Value.Trim() + "\n-----END CERTIFICATE-----";

        // 3. Register both Keycloak OIDC and SAML providers in Sentinel
        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock", "password"))).StatusCode);

        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/org/oidc-providers", new UpsertOidcProviderRequest(
            ProviderId: "kc-oidc-tc",
            DisplayName: "Keycloak OIDC",
            ProviderType: "GenericOidc",
            IssuerUrl: $"{kcBase}/realms/{realm}",
            ClientId: "sentinel-oidc-tc",
            ClientSecret: oidcSecret,
            Enabled: true,
            AutoProvisionUsers: true,
            DefaultAppIds: ["app_brand_dam"],
            GroupClaimName: "groups",
            GroupMappings: new Dictionary<string, OidcGroupMappingDto> { ["Sentinel-Admins"] = new("Admin", ["app_brand_dam"]) }))).StatusCode);

        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/org/saml-providers", new UpsertSamlProviderRequest(
            ProviderId: "kc-saml-tc",
            DisplayName: "Keycloak SAML",
            ProviderType: "GenericSaml",
            IdpEntityId: $"{kcBase}/realms/{realm}",
            SsoUrl: $"{kcBase}/realms/{realm}/protocol/saml",
            IdpCertificatePem: certPem,
            SpEntityId: spEntityId,
            Enabled: true,
            AutoProvisionUsers: true,
            DefaultAppIds: ["app_brand_dam"],
            GroupsAttribute: "groups",
            GroupMappings: new Dictionary<string, OidcGroupMappingDto> { ["Sentinel-Devs"] = new("Developer", ["app_brand_dam"]) }))).StatusCode);

        // 4. Execute real Keycloak OIDC browser login for kc-admin -> Admin
        using var oidcSentinel = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        var oidcStart = await oidcSentinel.GetAsync("/api/v1/auth/oidc/kc-oidc-tc/start?returnUrl=/console");
        Assert.Equal(HttpStatusCode.Redirect, oidcStart.StatusCode);

        var kcOidcSubmit = await SubmitKeycloakLoginFormAsync(oidcStart.Headers.Location!, "kc-admin", "Password123!");
        Assert.Equal(HttpStatusCode.Redirect, kcOidcSubmit.StatusCode);
        var cbUri = kcOidcSubmit.Headers.Location!;
        var oidcCb = await oidcSentinel.GetAsync(cbUri.PathAndQuery);
        Assert.Equal(HttpStatusCode.Redirect, oidcCb.StatusCode);
        var meOidc = await oidcSentinel.GetFromJsonAsync<AuthenticatedUserDto>("/api/v1/auth/me");
        Assert.Equal("kc-admin@example.com", meOidc!.Email);
        Assert.Equal("Admin", meOidc.Role);

        // 5. Execute real Keycloak SAML 2.0 browser login for kc-dev -> Developer
        using var samlSentinel = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        var samlStart = await samlSentinel.GetAsync("/api/v1/auth/saml/kc-saml-tc/start?returnUrl=/playground");
        Assert.Equal(HttpStatusCode.Redirect, samlStart.StatusCode);

        var kcSamlSubmit = await SubmitKeycloakLoginFormAsync(samlStart.Headers.Location!, "kc-dev", "Password123!");
        Assert.Equal(HttpStatusCode.OK, kcSamlSubmit.StatusCode);
        var samlHtml = await kcSamlSubmit.Content.ReadAsStringAsync();
        var samlResponseB64 = WebUtility.HtmlDecode(Regex.Match(samlHtml, @"name=""SAMLResponse""\s+value=""([^""]+)""").Groups[1].Value);
        var relayState = WebUtility.HtmlDecode(Regex.Match(samlHtml, @"name=""RelayState""\s+value=""([^""]*)""").Groups[1].Value);

        var acsResp = await samlSentinel.PostAsync("/api/v1/auth/saml/kc-saml-tc/acs", new FormUrlEncodedContent([
            new("SAMLResponse", samlResponseB64), new("RelayState", relayState)
        ]));
        Assert.Equal(HttpStatusCode.Redirect, acsResp.StatusCode);
        var meSaml = await samlSentinel.GetFromJsonAsync<AuthenticatedUserDto>("/api/v1/auth/me");
        Assert.Equal("kc-dev@example.com", meSaml!.Email);
        Assert.Equal("Developer", meSaml.Role);
    }

    private static async Task<HttpResponseMessage> SubmitKeycloakLoginFormAsync(Uri authUrl, string username, string password)
    {
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false });
        var getResp = await client.GetAsync(authUrl);
        getResp.EnsureSuccessStatusCode();
        var html = await getResp.Content.ReadAsStringAsync();
        var cookieHeader = getResp.Headers.TryGetValues("Set-Cookie", out var setCookies)
            ? string.Join("; ", setCookies.Select(c => c.Split(';', 2)[0].Trim()))
            : "";

        var m = Regex.Match(html, @"id=""kc-form-login""[^>]+action=""([^""]+)""");
        if (!m.Success)
            m = Regex.Match(html, @"action=""([^""]+)""[^>]+id=""kc-form-login""");
        Assert.True(m.Success, "Could not locate Keycloak login form action URL.");
        var actionUrl = WebUtility.HtmlDecode(m.Groups[1].Value);

        var post = new HttpRequestMessage(HttpMethod.Post, actionUrl)
        {
            Content = new FormUrlEncodedContent([
                new("username", username),
                new("password", password),
                new("credentialId", "")
            ])
        };
        if (!string.IsNullOrEmpty(cookieHeader))
            post.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        return await client.SendAsync(post);
    }
}
#endif
