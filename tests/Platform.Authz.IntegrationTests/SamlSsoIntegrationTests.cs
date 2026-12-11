#if SENTINEL_ENTERPRISE
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class SamlSsoIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly string _adminKey = $"saml_{Guid.NewGuid():N}";
    private readonly WebApplicationFactory<Program> _factory;

    public SamlSsoIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", "true");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
        });
    }

    private static (X509Certificate2 Cert, string CertPem) CreateEphemeralIdpCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=mock-okta-idp.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
        var pem = cert.ExportCertificatePem();
        return (cert, pem);
    }

    private static string BuildSignedSamlResponseBase64(
        X509Certificate2 signingCert,
        string issuer,
        string audience,
        string acsUrl,
        string? inResponseTo,
        string assertionId,
        string nameId,
        string email,
        string displayName,
        string[] groups,
        DateTimeOffset notBefore,
        DateTimeOffset notOnOrAfter,
        bool tamperAfterSigning = false,
        bool injectUnsignedXswAssertion = false)
    {
        var respId = "_resp_" + Guid.NewGuid().ToString("N")[..12];
        var nowStr = DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var nbStr = notBefore.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var noaStr = notOnOrAfter.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var inRespAttr = string.IsNullOrWhiteSpace(inResponseTo) ? "" : $@" InResponseTo=""{inResponseTo}""";
        var groupValues = string.Join("", groups.Select(g => $"<saml:AttributeValue>{g}</saml:AttributeValue>"));

        var xml = $"""
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{respId}" Version="2.0" IssueInstant="{nowStr}" Destination="{acsUrl}"{inRespAttr}>
              <saml:Issuer>{issuer}</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>
              <saml:Assertion ID="{assertionId}" Version="2.0" IssueInstant="{nowStr}">
                <saml:Issuer>{issuer}</saml:Issuer>
                <saml:Subject>
                  <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{nameId}</saml:NameID>
                  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <saml:SubjectConfirmationData NotOnOrAfter="{noaStr}" Recipient="{acsUrl}"{inRespAttr} />
                  </saml:SubjectConfirmation>
                </saml:Subject>
                <saml:Conditions NotBefore="{nbStr}" NotOnOrAfter="{noaStr}">
                  <saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AttributeStatement>
                  <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"><saml:AttributeValue>{displayName}</saml:AttributeValue></saml:Attribute>
                  <saml:Attribute Name="groups">{groupValues}</saml:Attribute>
                </saml:AttributeStatement>
              </saml:Assertion>
            </samlp:Response>
            """;

        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("saml", "urn:oasis:names:tc:SAML:2.0:assertion");
        var assertionEl = (XmlElement)doc.DocumentElement!.SelectSingleNode("saml:Assertion", nsm)!;

        // Sign the Assertion element using XML-DSig enveloped signature
        var signedXml = new SignedXml(doc) { SigningKey = signingCert.GetRSAPrivateKey() };
        var reference = new Reference { Uri = "#" + assertionId };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);
        signedXml.ComputeSignature();
        assertionEl.AppendChild(doc.ImportNode(signedXml.GetXml(), true));

        if (tamperAfterSigning)
        {
            var emailNode = assertionEl.SelectSingleNode(".//saml:AttributeValue", nsm)!;
            emailNode.InnerText = "attacker@evil.example.com";
        }

        if (injectUnsignedXswAssertion)
        {
            var fake = doc.CreateElement("saml", "Assertion", "urn:oasis:names:tc:SAML:2.0:assertion");
            fake.SetAttribute("ID", "_fake_xsw");
            doc.DocumentElement.AppendChild(fake);
        }

        return Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml));
    }

    [Fact]
    public async Task SamlSso_EndToEndFlow_AndSecurityGuardrails_Work()
    {
        var (idpCert, idpPem) = CreateEphemeralIdpCert();
        using var _ = idpCert;

        using var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.OK,
            (await admin.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("sentinelmock", "password"))).StatusCode);

        // 1. SSRF SsoUrl must be rejected (400/422)
        var ssrfResp = await admin.PostAsJsonAsync("/api/v1/org/saml-providers", new UpsertSamlProviderRequest(
            ProviderId: "bad-ssrf",
            DisplayName: "Bad SSRF",
            ProviderType: "OktaSaml",
            IdpEntityId: "https://idp.example.com",
            SsoUrl: "http://169.254.169.254/latest/meta-data",
            IdpCertificatePem: idpPem));
        Assert.True(ssrfResp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity);

        // 2. Create valid SAML 2.0 provider with JIT + Group -> Admin mapping
        var providerId = $"okta_saml_{Guid.NewGuid():N}"[..16];
        var spEntityId = $"http://localhost/api/v1/auth/saml/{providerId}/metadata";
        var acsUrl = $"http://localhost/api/v1/auth/saml/{providerId}/acs";

        var createResp = await admin.PostAsJsonAsync("/api/v1/org/saml-providers", new UpsertSamlProviderRequest(
            ProviderId: providerId,
            DisplayName: "Okta Corporate SAML",
            ProviderType: "OktaSaml",
            IdpEntityId: "https://idp.example.com/okta",
            SsoUrl: "https://idp.example.com/app/sentinel/sso/saml",
            IdpCertificatePem: idpPem,
            SpEntityId: spEntityId,
            Enabled: true,
            AutoProvisionUsers: true,
            DefaultAppIds: ["app_brand_dam"],
            GroupsAttribute: "groups",
            GroupMappings: new Dictionary<string, OidcGroupMappingDto>
            {
                ["Sentinel-Admins"] = new("Admin", ["app_brand_dam"], null)
            }));
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

        // 3. Bootstrap status lists enabled SAML provider & Metadata XML is served
        var status = await admin.GetFromJsonAsync<AuthBootstrapStatusDto>("/api/v1/auth/bootstrap-status");
        Assert.NotNull(status?.SamlProviders);
        Assert.Contains(status!.SamlProviders!, p => p.ProviderId == providerId);

        var metaXml = await admin.GetStringAsync($"/api/v1/auth/saml/{providerId}/metadata");
        Assert.Contains("SPSSODescriptor", metaXml);
        Assert.Contains(acsUrl, metaXml);

        // 4. SP-Initiated /start redirects to IdP with SAMLRequest and sets state cookie
        using var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        var startResp = await browser.GetAsync($"/api/v1/auth/saml/{providerId}/start?returnUrl=/console");
        Assert.Equal(HttpStatusCode.Redirect, startResp.StatusCode);
        Assert.StartsWith("https://idp.example.com/app/sentinel/sso/saml?SAMLRequest=", startResp.Headers.Location!.ToString());

        // 5. Security negative checks (tampered sig, XSW, expired, wrong audience) -> all 401!
        var now = DateTimeOffset.UtcNow;
        var tamperedB64 = BuildSignedSamlResponseBase64(idpCert, "https://idp.example.com/okta", spEntityId, acsUrl, null,
            "_a_tamper", "saml-alice@example.com", "saml-alice@example.com", "SAML Alice", ["Sentinel-Admins"],
            now.AddMinutes(-1), now.AddMinutes(5), tamperAfterSigning: true);
        var tamperedRes = await _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .PostAsync($"/api/v1/auth/saml/{providerId}/acs", new FormUrlEncodedContent([new("SAMLResponse", tamperedB64)]));
        Assert.Equal(HttpStatusCode.Unauthorized, tamperedRes.StatusCode);

        var xswB64 = BuildSignedSamlResponseBase64(idpCert, "https://idp.example.com/okta", spEntityId, acsUrl, null,
            "_a_xsw", "saml-alice@example.com", "saml-alice@example.com", "SAML Alice", ["Sentinel-Admins"],
            now.AddMinutes(-1), now.AddMinutes(5), injectUnsignedXswAssertion: true);
        var xswRes = await _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .PostAsync($"/api/v1/auth/saml/{providerId}/acs", new FormUrlEncodedContent([new("SAMLResponse", xswB64)]));
        Assert.Equal(HttpStatusCode.Unauthorized, xswRes.StatusCode);

        var expiredB64 = BuildSignedSamlResponseBase64(idpCert, "https://idp.example.com/okta", spEntityId, acsUrl, null,
            "_a_exp", "saml-alice@example.com", "saml-alice@example.com", "SAML Alice", ["Sentinel-Admins"],
            now.AddMinutes(-20), now.AddMinutes(-10));
        var expiredRes = await _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .PostAsync($"/api/v1/auth/saml/{providerId}/acs", new FormUrlEncodedContent([new("SAMLResponse", expiredB64)]));
        Assert.Equal(HttpStatusCode.Unauthorized, expiredRes.StatusCode);

        var wrongAudB64 = BuildSignedSamlResponseBase64(idpCert, "https://idp.example.com/okta", "https://wrong-sp.example.com", acsUrl, null,
            "_a_aud", "saml-alice@example.com", "saml-alice@example.com", "SAML Alice", ["Sentinel-Admins"],
            now.AddMinutes(-1), now.AddMinutes(5));
        var wrongAudRes = await _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .PostAsync($"/api/v1/auth/saml/{providerId}/acs", new FormUrlEncodedContent([new("SAMLResponse", wrongAudB64)]));
        Assert.Equal(HttpStatusCode.Unauthorized, wrongAudRes.StatusCode);

        // 6. Valid signed SAML assertion -> 302 redirect + sentinel_session cookie + JIT Admin user!
        using var samlClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        var validAssertionId = "_a_valid_" + Guid.NewGuid().ToString("N")[..8];
        var validB64 = BuildSignedSamlResponseBase64(idpCert, "https://idp.example.com/okta", spEntityId, acsUrl, null,
            validAssertionId, "saml-alice-sub", "saml-alice@example.com", "SAML Alice", ["Sentinel-Admins"],
            now.AddMinutes(-1), now.AddMinutes(5));

        var acsRes = await samlClient.PostAsync($"/api/v1/auth/saml/{providerId}/acs",
            new FormUrlEncodedContent([new("SAMLResponse", validB64), new("RelayState", "/console")]));
        Assert.Equal(HttpStatusCode.Redirect, acsRes.StatusCode);
        Assert.Equal("/console", acsRes.Headers.Location!.ToString());

        var me = await samlClient.GetFromJsonAsync<AuthenticatedUserDto>("/api/v1/auth/me");
        Assert.NotNull(me);
        Assert.Equal("saml-alice@example.com", me!.Email);
        Assert.Equal("Admin", me.Role);

        // 7. Replaying the exact same Assertion ID must fail with 401 Unauthorized!
        var replayRes = await _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false })
            .PostAsync($"/api/v1/auth/saml/{providerId}/acs",
                new FormUrlEncodedContent([new("SAMLResponse", validB64)]));
        Assert.Equal(HttpStatusCode.Unauthorized, replayRes.StatusCode);

        // 8. Delete SAML provider cleans up
        var delResp = await admin.DeleteAsync($"/api/v1/org/saml-providers/{providerId}");
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);
    }
}
#endif
