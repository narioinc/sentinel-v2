using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Enterprise.Saml;

public static class EnterpriseSamlEndpoints
{
    public static void Map(EnterpriseRouteHost host)
    {
        var auth = host.AuthGroup;
        var org = host.OrgGroup;

        auth.MapGet("/saml/{providerId}/metadata", async (
            string providerId,
            HttpContext http,
            OrgIdentityService orgIdentity,
            ISentinelEditionInfo editionInfo,
            CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);

            var provider = await orgIdentity.GetSamlProviderForLoginAsync(providerId, ct);
            if (provider is null)
                return Results.NotFound(new { title = $"SAML provider '{providerId}' not found or disabled." });

            var baseOrigin = $"{http.Request.Scheme}://{http.Request.Host}";
            var acsUrl = $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/acs";
            var spEntityId = string.IsNullOrWhiteSpace(provider.SpEntityId)
                ? $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/metadata"
                : provider.SpEntityId;

            var xml = SamlProtocolHelper.BuildSpMetadataXml(spEntityId, acsUrl);
            return Results.Text(xml, "application/samlmetadata+xml; charset=utf-8");
        })
        .AllowAnonymous()
        .WithName("GetSamlServiceProviderMetadata");

        auth.MapGet("/saml/{providerId}/start", async (
            string providerId,
            string? returnUrl,
            HttpContext http,
            OrgIdentityService orgIdentity,
            IdentityCryptoAndTotpService crypto,
            ISentinelEditionInfo editionInfo,
            TimeProvider clock,
            CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);

            var provider = await orgIdentity.GetSamlProviderForLoginAsync(providerId, ct);
            if (provider is null)
                return Results.NotFound(new { title = $"SAML provider '{providerId}' not found or disabled." });

            var baseOrigin = $"{http.Request.Scheme}://{http.Request.Host}";
            var acsUrl = $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/acs";
            var spEntityId = string.IsNullOrWhiteSpace(provider.SpEntityId)
                ? $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/metadata"
                : provider.SpEntityId;
            var safeReturn = host.SanitizeLocalReturnUrl(returnUrl);

            var (requestId, redirectUrl) = SamlProtocolHelper.BuildHttpRedirectAuthnRequest(
                provider.SsoUrl, spEntityId, acsUrl, safeReturn, clock.GetUtcNow());

            var statePayload = JsonSerializer.Serialize(new
            {
                providerId = provider.ProviderId,
                requestId,
                returnUrl = safeReturn
            });
            http.Response.Cookies.Append("sentinel_saml_state", crypto.ProtectSecret(statePayload), new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Lax,
                Secure = http.Request.IsHttps,
                Path = "/api/v1/auth/saml",
                MaxAge = TimeSpan.FromMinutes(10)
            });

            return Results.Redirect(redirectUrl);
        })
        .AllowAnonymous()
        .WithName("StartFederatedSamlLogin");

        auth.MapPost("/saml/{providerId}/acs", async (
            string providerId,
            HttpContext http,
            OrgIdentityService orgIdentity,
            IdentityCryptoAndTotpService crypto,
            ISentinelEditionInfo editionInfo,
            TimeProvider clock,
            CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);

            var provider = await orgIdentity.GetSamlProviderForLoginAsync(providerId, ct);
            if (provider is null)
                return Results.NotFound(new { title = $"SAML provider '{providerId}' not found or disabled." });

            if (!http.Request.HasFormContentType)
                return Results.BadRequest(new { title = "SAML ACS requires application/x-www-form-urlencoded body." });

            var form = await http.Request.ReadFormAsync(ct);
            var samlResponse = form["SAMLResponse"].ToString();
            var relayState = form["RelayState"].ToString();

            string? expectedRequestId = null;
            string? savedReturnUrl = null;
            if (http.Request.Cookies.TryGetValue("sentinel_saml_state", out var rawCookie))
            {
                http.Response.Cookies.Delete("sentinel_saml_state", new CookieOptions { Path = "/api/v1/auth/saml" });
                var unprotected = crypto.UnprotectSecret(rawCookie);
                if (!string.IsNullOrWhiteSpace(unprotected))
                {
                    using var doc = JsonDocument.Parse(unprotected);
                    var cookiePid = doc.RootElement.TryGetProperty("providerId", out var pEl) ? pEl.GetString() : null;
                    if (!string.Equals(cookiePid, provider.ProviderId, StringComparison.OrdinalIgnoreCase))
                        return Results.Unauthorized();
                    expectedRequestId = doc.RootElement.TryGetProperty("requestId", out var rEl) ? rEl.GetString() : null;
                    savedReturnUrl = doc.RootElement.TryGetProperty("returnUrl", out var uEl) ? uEl.GetString() : null;
                }
            }

            var baseOrigin = $"{http.Request.Scheme}://{http.Request.Host}";
            var acsUrl = $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/acs";
            var spEntityId = string.IsNullOrWhiteSpace(provider.SpEntityId)
                ? $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/metadata"
                : provider.SpEntityId;

            try
            {
                var assertion = SamlProtocolHelper.ValidateSamlResponse(
                    base64SamlResponse: samlResponse,
                    providerId: provider.ProviderId,
                    expectedIdpEntityId: provider.IdpEntityId,
                    expectedSpEntityId: spEntityId,
                    expectedAcsUrl: acsUrl,
                    expectedInResponseTo: expectedRequestId,
                    idpCertificatePem: provider.IdpCertificatePem,
                    emailAttribute: provider.EmailAttribute,
                    displayNameAttribute: provider.DisplayNameAttribute,
                    groupsAttribute: provider.GroupsAttribute,
                    nowUtc: clock.GetUtcNow());

                var loginRes = await orgIdentity.CompleteSamlLoginAsync(provider, assertion, ct);
                if (!string.IsNullOrWhiteSpace(loginRes.AccessToken))
                    host.SetSessionCookie(http, loginRes.AccessToken);

                return Results.Redirect(host.SanitizeLocalReturnUrl(savedReturnUrl ?? relayState));
            }
            catch (UnauthorizedAccessException ex)
            {
                return Results.Problem(title: "SAML Authentication Failed", detail: ex.Message, statusCode: StatusCodes.Status401Unauthorized);
            }
        })
        .AllowAnonymous()
        .DisableAntiforgery()
        .WithName("CompleteFederatedSamlLogin");

        // Admin-managed Federated SAML 2.0 Providers
        org.MapGet("/saml-providers", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, ISentinelEditionInfo editionInfo, CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
            return Results.Ok(await orgIdentity.ListSamlProvidersAsync(ct, user.FindFirst("org_id")?.Value));
        }).WithName("ListSamlProviders");

        org.MapPost("/saml-providers", async (UpsertSamlProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, ISentinelEditionInfo editionInfo, CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await host.EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            var saved = await orgIdentity.UpsertSamlProviderAsync(req, ct, callerOrgId);
            return Results.Created($"/api/v1/org/saml-providers/{saved.ProviderId}", saved);
        }).WithName("CreateSamlProvider");

        org.MapPut("/saml-providers/{providerId}", async (string providerId, UpsertSamlProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, ISentinelEditionInfo editionInfo, CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await host.EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            return Results.Ok(await orgIdentity.UpsertSamlProviderAsync(req with { ProviderId = providerId }, ct, callerOrgId));
        }).WithName("UpdateSamlProvider");

        org.MapDelete("/saml-providers/{providerId}", async (string providerId, ClaimsPrincipal user, OrgIdentityService orgIdentity, ISentinelEditionInfo editionInfo, CancellationToken ct) =>
        {
            if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
            return await orgIdentity.DeleteSamlProviderAsync(providerId, ct, user.FindFirst("org_id")?.Value) ? Results.NoContent() : Results.NotFound();
        }).WithName("DeleteSamlProvider");
    }
}
