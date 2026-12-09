using System.Net;
using System.Net.Sockets;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

public static class AuthAndOrgEndpoints
{
    private const string OidcStateCookie = "sentinel_oidc_state";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static IEndpointRouteBuilder MapAuthAndOrgEndpoints(this IEndpointRouteBuilder app)
    {
        var auth = app.MapGroup("/api/v1/auth");

        // --- Public Auth & First-Run Bootstrap ---
        auth.MapGet("/bootstrap-status", async (OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.GetBootstrapStatusAsync(ct)))
            .AllowAnonymous()
            .WithName("GetAuthBootstrapStatus");

        auth.MapPost("/bootstrap", async (
            BootstrapOrganizationRequest req,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            var res = await orgIdentity.BootstrapOrganizationAsync(req, ct);
            if (!string.IsNullOrWhiteSpace(res.AccessToken))
                SetSessionCookie(http, res.AccessToken);
            return Results.Created("/api/v1/auth/me", res);
        })
        .AllowAnonymous()
        .WithName("BootstrapSentinelOrganization");

        auth.MapPost("/register", async (
            BootstrapOrganizationRequest req,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            var res = await orgIdentity.RegisterAccountAsync(req, ct);
            if (!string.IsNullOrWhiteSpace(res.AccessToken))
                SetSessionCookie(http, res.AccessToken);
            return Results.Created("/api/v1/auth/me", res);
        })
        .AllowAnonymous()
        .WithName("RegisterSentinelAccount");

        auth.MapPost("/login", async (
            LoginRequest req,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            var res = await orgIdentity.LoginAsync(req, ct);
            if (res.Authenticated && !string.IsNullOrWhiteSpace(res.AccessToken))
                SetSessionCookie(http, res.AccessToken);
            return Results.Ok(res);
        })
        .AllowAnonymous()
        .WithName("LoginWithPassword");

        auth.MapPost("/login/2fa", async (
            VerifyTwoFactorLoginRequest req,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            var res = await orgIdentity.VerifyTwoFactorLoginAsync(req, ct);
            if (res.Authenticated && !string.IsNullOrWhiteSpace(res.AccessToken))
                SetSessionCookie(http, res.AccessToken);
            return Results.Ok(res);
        })
        .AllowAnonymous()
        .WithName("VerifyTwoFactorLogin");

        auth.MapPost("/logout", (HttpContext http) =>
        {
            http.Response.Cookies.Delete(UserSessionAuthHandler.CookieName, new CookieOptions { Path = "/" });
            return Results.NoContent();
        })
        .AllowAnonymous()
        .WithName("LogoutSession");

        // --- Federated OIDC / OAuth SSO (Authorization Code + PKCE) ---
        auth.MapGet("/oidc/{providerId}/start", async (
            string providerId,
            string? returnUrl,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            var loaded = await orgIdentity.GetOidcProviderForLoginAsync(providerId, ct);
            if (loaded is null)
                return Results.NotFound(new { error = $"OIDC provider '{providerId}' is not configured or disabled." });

            var provider = loaded.Value.Provider;
            await EnsureSafeOidcIssuerUrlAsync(provider.IssuerUrl, http, ct);

            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            var discoveryDoc = await client.GetFromJsonAsync<JsonElement>($"{provider.IssuerUrl}/.well-known/openid-configuration", ct);
            var authEndpoint = discoveryDoc.GetProperty("authorization_endpoint").GetString()!;

            var state = IdentityCryptoAndTotpService.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
            var nonce = IdentityCryptoAndTotpService.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
            var verifier = IdentityCryptoAndTotpService.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
            var challenge = IdentityCryptoAndTotpService.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
            var callbackUrl = $"{http.Request.Scheme}://{http.Request.Host}/api/v1/auth/oidc/{Uri.EscapeDataString(providerId)}/callback";
            var safeReturnUrl = SanitizeLocalReturnUrl(returnUrl);

            var statePayload = JsonSerializer.Serialize(new { state, nonce, verifier, callbackUrl, returnUrl = safeReturnUrl });
            http.Response.Cookies.Append(OidcStateCookie, Convert.ToBase64String(Encoding.UTF8.GetBytes(statePayload)), new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Lax,
                Secure = http.Request.IsHttps,
                Path = "/",
                MaxAge = TimeSpan.FromMinutes(10)
            });

            var redirectUrl = $"{authEndpoint}?response_type=code"
                + $"&client_id={Uri.EscapeDataString(provider.ClientId)}"
                + $"&redirect_uri={Uri.EscapeDataString(callbackUrl)}"
                + $"&scope={Uri.EscapeDataString(provider.Scopes)}"
                + $"&state={Uri.EscapeDataString(state)}"
                + $"&nonce={Uri.EscapeDataString(nonce)}"
                + $"&code_challenge={Uri.EscapeDataString(challenge)}"
                + "&code_challenge_method=S256";

            return Results.Redirect(redirectUrl);
        })
        .AllowAnonymous()
        .WithName("StartFederatedOidcLogin");

        auth.MapGet("/oidc/{providerId}/callback", async (
            string providerId,
            string? code,
            string? state,
            string? error,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
            if (!string.IsNullOrWhiteSpace(error) || string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(state))
                return Results.BadRequest(new { error = error ?? "Missing OIDC authorization code or state." });

            var rawCookie = http.Request.Cookies[OidcStateCookie];
            http.Response.Cookies.Delete(OidcStateCookie, new CookieOptions { Path = "/" });
            if (string.IsNullOrWhiteSpace(rawCookie))
                return Results.BadRequest(new { error = "OIDC login state expired. Please try again." });

            var saved = JsonSerializer.Deserialize<JsonElement>(Encoding.UTF8.GetString(Convert.FromBase64String(rawCookie)));
            if (!string.Equals(saved.GetProperty("state").GetString(), state, StringComparison.Ordinal))
                return Results.BadRequest(new { error = "OIDC state mismatch." });

            var loaded = await orgIdentity.GetOidcProviderForLoginAsync(providerId, ct);
            if (loaded is null)
                return Results.NotFound(new { error = "OIDC provider not found." });

            var (provider, clientSecret) = loaded.Value;
            await EnsureSafeOidcIssuerUrlAsync(provider.IssuerUrl, http, ct);

            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            var discoveryDoc = await client.GetFromJsonAsync<JsonElement>($"{provider.IssuerUrl}/.well-known/openid-configuration", ct);
            var tokenEndpoint = discoveryDoc.GetProperty("token_endpoint").GetString()!;
            var jwksUri = discoveryDoc.GetProperty("jwks_uri").GetString()!;
            var discoveryIssuer = discoveryDoc.TryGetProperty("issuer", out var issProp) ? issProp.GetString() : provider.IssuerUrl;

            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = saved.GetProperty("callbackUrl").GetString()!,
                ["client_id"] = provider.ClientId,
                ["code_verifier"] = saved.GetProperty("verifier").GetString()!
            };
            if (!string.IsNullOrWhiteSpace(clientSecret))
                form["client_secret"] = clientSecret;

            var tokenResp = await client.PostAsync(tokenEndpoint, new FormUrlEncodedContent(form), ct);
            if (!tokenResp.IsSuccessStatusCode)
                return Results.Unauthorized();

            var tokenJson = await tokenResp.Content.ReadFromJsonAsync<JsonElement>(ct);
            var idToken = tokenJson.GetProperty("id_token").GetString()!;

            // Cryptographically verify ID token signature against IdP JWKS, issuer, audience, lifetime, and nonce
            await EnsureSafeOidcIssuerUrlAsync(jwksUri, http, ct);
            var jwksJson = await client.GetStringAsync(jwksUri, ct);
            var jwks = new JsonWebKeySet(jwksJson);
            var jwtHandler = new JsonWebTokenHandler();
            var validationResult = await jwtHandler.ValidateTokenAsync(idToken, new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = jwks.GetSigningKeys(),
                ValidateIssuer = true,
                ValidIssuers = new[] { provider.IssuerUrl, discoveryIssuer }.Where(x => !string.IsNullOrWhiteSpace(x))!,
                ValidateAudience = true,
                ValidAudience = provider.ClientId,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromMinutes(2)
            });

            if (!validationResult.IsValid)
                return Results.Unauthorized();

            var expectedNonce = saved.TryGetProperty("nonce", out var np) ? np.GetString() : null;
            var tokenNonce = validationResult.ClaimsIdentity.FindFirst("nonce")?.Value;
            if (!string.IsNullOrWhiteSpace(expectedNonce) && !string.Equals(expectedNonce, tokenNonce, StringComparison.Ordinal))
                return Results.Unauthorized();

            var sub = validationResult.ClaimsIdentity.FindFirst("sub")?.Value
                      ?? validationResult.ClaimsIdentity.FindFirst(ClaimTypes.NameIdentifier)?.Value
                      ?? throw new UnauthorizedAccessException("OIDC ID token missing 'sub' claim.");
            var email = validationResult.ClaimsIdentity.FindFirst("email")?.Value
                        ?? validationResult.ClaimsIdentity.FindFirst(ClaimTypes.Email)?.Value
                        ?? $"{sub}@{providerId}.local";
            var name = validationResult.ClaimsIdentity.FindFirst("name")?.Value ?? email;

            List<string>? groups = null;
            if (!string.IsNullOrWhiteSpace(provider.GroupClaimName))
            {
                var groupClaims = validationResult.ClaimsIdentity.FindAll(provider.GroupClaimName)
                    .Select(c => c.Value)
                    .Where(v => !string.IsNullOrWhiteSpace(v))
                    .ToList();
                if (groupClaims.Count > 0)
                    groups = groupClaims;
            }

            var loginRes = await orgIdentity.CompleteFederatedLoginAsync(provider, sub, email, name, groups, ct);
            if (!string.IsNullOrWhiteSpace(loginRes.AccessToken))
                SetSessionCookie(http, loginRes.AccessToken);

            var returnUrl = saved.TryGetProperty("returnUrl", out var ru) ? ru.GetString() : "/";
            return Results.Redirect(SanitizeLocalReturnUrl(returnUrl));
        })
        .AllowAnonymous()
        .WithName("CompleteFederatedOidcLogin");

        // --- Federated SAML 2.0 SSO (Okta, Microsoft Entra ID, ADFS, Ping, OneLogin) ---
        auth.MapGet("/saml/{providerId}/metadata", async (
            string providerId,
            HttpContext http,
            OrgIdentityService orgIdentity,
            CancellationToken ct) =>
        {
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
            TimeProvider clock,
            CancellationToken ct) =>
        {
            var provider = await orgIdentity.GetSamlProviderForLoginAsync(providerId, ct);
            if (provider is null)
                return Results.NotFound(new { title = $"SAML provider '{providerId}' not found or disabled." });

            var baseOrigin = $"{http.Request.Scheme}://{http.Request.Host}";
            var acsUrl = $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/acs";
            var spEntityId = string.IsNullOrWhiteSpace(provider.SpEntityId)
                ? $"{baseOrigin}/api/v1/auth/saml/{Uri.EscapeDataString(provider.ProviderId)}/metadata"
                : provider.SpEntityId;
            var safeReturn = SanitizeLocalReturnUrl(returnUrl);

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
            TimeProvider clock,
            CancellationToken ct) =>
        {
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
                    SetSessionCookie(http, loginRes.AccessToken);

                return Results.Redirect(SanitizeLocalReturnUrl(savedReturnUrl ?? relayState));
            }
            catch (UnauthorizedAccessException ex)
            {
                return Results.Problem(title: "SAML Authentication Failed", detail: ex.Message, statusCode: StatusCodes.Status401Unauthorized);
            }
        })
        .AllowAnonymous()
        .DisableAntiforgery()
        .WithName("CompleteFederatedSamlLogin");

        // --- Authenticated Self-Service (Profile, Password, Optional 2FA) ---
        auth.MapGet("/me", async (ClaimsPrincipal user, HttpContext http, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            if (http.Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto cached)
                return Results.Ok(cached);

            var userId = user.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(userId))
                return Results.Unauthorized();

            var dto = await orgIdentity.GetAuthenticatedUserAsync(userId, ct);
            return dto is not null ? Results.Ok(dto) : Results.Unauthorized();
        })
        .RequireAuthorization()
        .WithName("GetCurrentAuthenticatedUser");

        auth.MapPost("/change-password", async (ChangePasswordRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            var userId = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? throw new UnauthorizedAccessException();
            await orgIdentity.ChangePasswordAsync(userId, req, ct);
            return Results.NoContent();
        })
        .RequireAuthorization()
        .WithName("ChangeOwnPassword");

        auth.MapPost("/2fa/enroll", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            var userId = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? throw new UnauthorizedAccessException();
            return Results.Ok(await orgIdentity.BeginTwoFactorEnrollmentAsync(userId, ct));
        })
        .RequireAuthorization()
        .WithName("EnrollTwoFactorAuth");

        auth.MapPost("/2fa/confirm", async (ConfirmTwoFactorRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            var userId = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? throw new UnauthorizedAccessException();
            return Results.Ok(await orgIdentity.ConfirmTwoFactorEnrollmentAsync(userId, req, ct));
        })
        .RequireAuthorization()
        .WithName("ConfirmTwoFactorAuth");

        auth.MapPost("/2fa/disable", async (DisableTwoFactorRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            var userId = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? throw new UnauthorizedAccessException();
            await orgIdentity.DisableTwoFactorAsync(userId, req, ct);
            return Results.NoContent();
        })
        .RequireAuthorization()
        .WithName("DisableTwoFactorAuth");

        // --- Organization, Users, Sentinel Access Policies & Federated OIDC (Admin Only) ---
        var org = app.MapGroup("/api/v1/org").RequireAuthorization("PlatformAdminOnly");

        static async Task EnsureAppsBelongToOrgAsync(IAuthzStore authzStore, string? callerOrgId, IReadOnlyList<string>? appIds, CancellationToken ct)
        {
            if (string.IsNullOrWhiteSpace(callerOrgId) || appIds is null || appIds.Count == 0)
                return;

            foreach (var appId in appIds.Where(a => !string.IsNullOrWhiteSpace(a)))
            {
                var target = await authzStore.GetAppAsync(appId.Trim(), ct);
                if (target is not null && !string.Equals(target.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
                    throw new CrossOrgAccessException($"Application '{appId}' does not belong to your organization.");
            }
        }

        org.MapGet("/", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.GetOrganizationSummaryAsync(ct, user.FindFirst("org_id")?.Value)))
            .WithName("GetOrganizationSummary");

        org.MapGet("/users", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.ListUsersAsync(ct, user.FindFirst("org_id")?.Value)))
            .WithName("ListOrganizationUsers");

        org.MapPost("/users", async (CreateOrgUserRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.AssignedAppIds, ct);
            var created = await orgIdentity.CreateUserAsync(req, user.Identity?.Name ?? "admin", ct, callerOrgId);
            return Results.Created($"/api/v1/org/users/{created.UserId}", created);
        }).WithName("CreateOrganizationUser");

        org.MapPut("/users/{userId}", async (string userId, UpdateOrgUserRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.AssignedAppIds, ct);
            return Results.Ok(await orgIdentity.UpdateUserAsync(userId, req, user.Identity?.Name ?? "admin", ct, callerOrgId));
        }).WithName("UpdateOrganizationUser");

        org.MapPost("/users/{userId}/reset-2fa", async (string userId, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            await orgIdentity.ResetUserTwoFactorAsync(userId, ct, user.FindFirst("org_id")?.Value);
            return Results.NoContent();
        }).WithName("ResetUserTwoFactorAuth");

        // Admin-managed Sentinel Access Policies (reusable fine-grained Resource x Action policies for Developers)
        org.MapGet("/access-policies", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.ListAccessPoliciesAsync(ct, user.FindFirst("org_id")?.Value)))
            .WithName("ListSentinelAccessPolicies");

        org.MapPost("/access-policies", async (UpsertSentinelAccessPolicyRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
        {
            var saved = await orgIdentity.UpsertAccessPolicyAsync(req, user.Identity?.Name ?? "admin", ct, user.FindFirst("org_id")?.Value);
            return Results.Created($"/api/v1/org/access-policies/{saved.AccessPolicyId}", saved);
        }).WithName("CreateSentinelAccessPolicy");

        org.MapPut("/access-policies/{accessPolicyId}", async (string accessPolicyId, UpsertSentinelAccessPolicyRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.UpsertAccessPolicyAsync(req with { AccessPolicyId = accessPolicyId }, user.Identity?.Name ?? "admin", ct, user.FindFirst("org_id")?.Value)))
            .WithName("UpdateSentinelAccessPolicy");

        org.MapDelete("/access-policies/{accessPolicyId}", async (string accessPolicyId, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            await orgIdentity.DeleteAccessPolicyAsync(accessPolicyId, ct, user.FindFirst("org_id")?.Value) ? Results.NoContent() : Results.NotFound())
            .WithName("DeleteSentinelAccessPolicy");

        // Admin-managed Federated OIDC Providers (Okta, Azure B2C, AWS Cognito, etc.)
        org.MapGet("/oidc-providers", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.ListOidcProvidersAsync(ct, user.FindFirst("org_id")?.Value)))
            .WithName("ListOidcProviders");

        org.MapPost("/oidc-providers", async (UpsertOidcProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            var saved = await orgIdentity.UpsertOidcProviderAsync(req, ct, callerOrgId);
            return Results.Created($"/api/v1/org/oidc-providers/{saved.ProviderId}", saved);
        }).WithName("CreateOidcProvider");

        org.MapPut("/oidc-providers/{providerId}", async (string providerId, UpsertOidcProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            return Results.Ok(await orgIdentity.UpsertOidcProviderAsync(req with { ProviderId = providerId }, ct, callerOrgId));
        }).WithName("UpdateOidcProvider");

        org.MapDelete("/oidc-providers/{providerId}", async (string providerId, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            await orgIdentity.DeleteOidcProviderAsync(providerId, ct, user.FindFirst("org_id")?.Value) ? Results.NoContent() : Results.NotFound())
            .WithName("DeleteOidcProvider");

        // Admin-managed Federated SAML 2.0 Providers (Okta, Microsoft Entra ID, ADFS, Ping, OneLogin)
        org.MapGet("/saml-providers", async (ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            Results.Ok(await orgIdentity.ListSamlProvidersAsync(ct, user.FindFirst("org_id")?.Value)))
            .WithName("ListSamlProviders");

        org.MapPost("/saml-providers", async (UpsertSamlProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            var saved = await orgIdentity.UpsertSamlProviderAsync(req, ct, callerOrgId);
            return Results.Created($"/api/v1/org/saml-providers/{saved.ProviderId}", saved);
        }).WithName("CreateSamlProvider");

        org.MapPut("/saml-providers/{providerId}", async (string providerId, UpsertSamlProviderRequest req, ClaimsPrincipal user, OrgIdentityService orgIdentity, IAuthzStore authzStore, CancellationToken ct) =>
        {
            var callerOrgId = user.FindFirst("org_id")?.Value;
            await EnsureAppsBelongToOrgAsync(authzStore, callerOrgId, req.DefaultAppIds, ct);
            return Results.Ok(await orgIdentity.UpsertSamlProviderAsync(req with { ProviderId = providerId }, ct, callerOrgId));
        }).WithName("UpdateSamlProvider");

        org.MapDelete("/saml-providers/{providerId}", async (string providerId, ClaimsPrincipal user, OrgIdentityService orgIdentity, CancellationToken ct) =>
            await orgIdentity.DeleteSamlProviderAsync(providerId, ct, user.FindFirst("org_id")?.Value) ? Results.NoContent() : Results.NotFound())
            .WithName("DeleteSamlProvider");

        return app;
    }

    private static string SanitizeLocalReturnUrl(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl)) return "/";
        var trimmed = returnUrl.Trim();
        // Prevent open redirects (block protocol-relative //evil.com, backslashes, or absolute URLs)
        if (!trimmed.StartsWith('/') || trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith("/\\", StringComparison.Ordinal))
            return "/";
        return trimmed;
    }

    private static async Task EnsureSafeOidcIssuerUrlAsync(string url, HttpContext http, CancellationToken ct)
    {
        var allowInsecure = string.Equals(
            http.RequestServices.GetService<IConfiguration>()?["Auth:AllowInsecureIdpUrls"],
            "true",
            StringComparison.OrdinalIgnoreCase);

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            throw new AuthzValidationException("Invalid OIDC endpoint URL.");

        if (allowInsecure && (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            return;

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new AuthzValidationException("OIDC endpoints must use HTTPS.");
        }

        if (uri.IsLoopback)
            throw new AuthzValidationException("OIDC endpoints cannot target loopback addresses.");

        var addresses = await Dns.GetHostAddressesAsync(uri.Host, ct);
        foreach (var ip in addresses)
        {
            if (IsPrivateOrReservedIp(ip))
                throw new AuthzValidationException("OIDC endpoints cannot resolve to private, loopback, or link-local IP ranges.");
        }
    }

    private static bool IsPrivateOrReservedIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || b[0] == 127
                || b[0] == 0;
        }
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Loopback);
    }

    private static void SetSessionCookie(HttpContext http, string token)
    {
        http.Response.Cookies.Append(UserSessionAuthHandler.CookieName, token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = http.Request.IsHttps,
            Path = "/",
            MaxAge = TimeSpan.FromHours(12)
        });
    }
}
