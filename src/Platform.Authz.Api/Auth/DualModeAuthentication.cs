using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Auth;

/// <summary>
/// Endpoint metadata specifying the Sentinel service resource and action required for App API Key authorization.
/// </summary>
public sealed record SentinelResourceRequirement(
    string Resource,
    string Action,
    string? SubResourceRouteKey = null,
    bool RequirePlatformAdminForNonKeyCallers = false);

public static class SentinelEndpointAuthExtensions
{
    public static RouteHandlerBuilder RequireKeyPermission(
        this RouteHandlerBuilder builder,
        string resource,
        string action,
        string? subResourceRouteKey = null,
        bool requirePlatformAdminForNonKeyCallers = false)
    {
        return builder.WithMetadata(new SentinelResourceRequirement(
            resource,
            action,
            subResourceRouteKey,
            requirePlatformAdminForNonKeyCallers));
    }
}

/// <summary>
/// Authenticates SDK-to-service calls via the pluggable <see cref="ISentinelCallAuthenticator"/>
/// (defaults to <see cref="BuiltInApiKeyAuthenticator"/> for <c>X-Api-Key</c> and BYOK external keys;
/// developers can replace it via <c>AddSentinelCallAuthenticator&lt;T&gt;()</c> for HMAC, gateway tokens, etc.).
/// Works in both production and development environments regardless of <c>Auth:EnableDevHeaders</c>.
/// </summary>
public sealed class ApiKeyAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    ISentinelCallAuthenticator authenticator)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "AppApiKey";
    public const string AuthnResultItemKey = "Sentinel.AuthnResult";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in Request.Headers)
        {
            var val = kv.Value.FirstOrDefault();
            if (!string.IsNullOrEmpty(val))
                headers[kv.Key] = val;
        }

        var isGrpc = Request.ContentType?.StartsWith("application/grpc", StringComparison.OrdinalIgnoreCase) == true;
        var routeAppId = Request.RouteValues["appId"]?.ToString();

        var result = await authenticator.AuthenticateAsync(
            new SentinelAuthnContext(headers, routeAppId, isGrpc ? "grpc" : "http"),
            Context.RequestAborted);

        if (result is null)
            return AuthenticateResult.NoResult();

        if (!result.Succeeded)
            return AuthenticateResult.Fail(result.FailureReason ?? "Authentication failed.");

        Context.Items[AuthnResultItemKey] = result;

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, result.PrincipalName ?? $"custom:{result.KeyId ?? "caller"}")
        };
        if (!string.IsNullOrWhiteSpace(result.AppId))
            claims.Add(new Claim("app_id", result.AppId));
        if (!string.IsNullOrWhiteSpace(result.KeyId))
            claims.Add(new Claim("api_key_id", result.KeyId));
        if (result.IsPlatformAdmin)
            claims.Add(new Claim(ClaimTypes.Role, "Platform.Admin"));
        if (result.Claims is not null)
        {
            foreach (var c in result.Claims)
                claims.Add(new Claim(c.Key, c.Value));
        }

        var identity = new ClaimsIdentity(claims, SchemeName);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }
}

public sealed class DevHeaderAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IConfiguration configuration)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "DevOrBearer";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var enableDevHeaders = bool.TryParse(configuration["Auth:EnableDevHeaders"], out var b) && b;
        if (!enableDevHeaders)
            return Task.FromResult(AuthenticateResult.NoResult());

        var claims = new List<Claim>();
        var actor = Request.Headers["X-Actor"].FirstOrDefault() ?? "operator@platform.internal";
        claims.Add(new Claim(ClaimTypes.Name, actor));

        var expectedAdminKey = configuration["Auth:PlatformAdminKey"];
        var suppliedAdminKey = Request.Headers["X-Platform-Admin-Key"].FirstOrDefault();

        if (!string.IsNullOrWhiteSpace(suppliedAdminKey))
        {
            if (string.IsNullOrWhiteSpace(expectedAdminKey) ||
                !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(suppliedAdminKey),
                    Encoding.UTF8.GetBytes(expectedAdminKey)))
                return Task.FromResult(AuthenticateResult.Fail("Invalid X-Platform-Admin-Key."));

            claims.Add(new Claim(ClaimTypes.Role, "Platform.Admin"));
        }

        var appIdHeader = Request.Headers["X-App-Id"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(appIdHeader))
            claims.Add(new Claim("app_id", appIdHeader.Trim()));

        var oauthClientHeader = Request.Headers["X-OAuth-Client-Id"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(oauthClientHeader))
            claims.Add(new Claim("client_id", oauthClientHeader.Trim()));

        var strictAuth = !bool.TryParse(configuration["Auth:RequireExplicitCredentials"], out var reqExplicit) || reqExplicit;
        if (claims.Count == 1 && strictAuth)
            return Task.FromResult(AuthenticateResult.NoResult());

        if (claims.Count == 1 && !strictAuth)
            claims.Add(new Claim(ClaimTypes.Role, "Platform.Admin"));

        var identity = new ClaimsIdentity(claims, SchemeName);
        var principal = new ClaimsPrincipal(identity);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName)));
    }
}

/// <summary>
/// Enforces tenant isolation and fine-grained App API Key policies on /api/v1/apps/{appId}/* endpoints:
/// - Platform.Admin can access any app.
/// - An App API Key (<c>X-Api-Key</c>) must match <c>app_id == {appId}</c> AND its fine-grained
///   <see cref="AppKeyPolicyDto"/> must explicitly allow the endpoint's <see cref="SentinelResourceRequirement"/>.
/// - A JWT/dev app token with claim <c>app_id == {appId}</c> can access its own app (subject to admin-only actions).
/// - On DataPlane (/authorize/*) checks, a peer app with client_id/azp registered in app_m2m_clients
///   for {appId} is permitted to execute M2M checks.
/// </summary>
public sealed class AppScopeEndpointFilter(IAuthzStore store, bool allowRegisteredM2mCallers = false) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var user = context.HttpContext.User;
        if (user.IsInRole("Platform.Admin"))
            return await next(context);

        var routeAppId = context.HttpContext.Request.RouteValues["appId"]?.ToString();
        if (string.IsNullOrWhiteSpace(routeAppId))
            return await next(context);

        var requirement = context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<SentinelResourceRequirement>();

        // Pluggable Authenticator / App API Key path: delegate to ISentinelCallAuthorizer (fail-closed)
        if (string.Equals(user.Identity?.AuthenticationType, ApiKeyAuthHandler.SchemeName, StringComparison.Ordinal))
        {
            if (requirement is null)
            {
                return Results.Problem(
                    title: "API Key Policy Denied",
                    detail: "Endpoint does not declare a Sentinel resource permission for App API Key access.",
                    statusCode: StatusCodes.Status403Forbidden);
            }

            if (context.HttpContext.Items[ApiKeyAuthHandler.AuthnResultItemKey] is not SentinelAuthnResult authnResult)
            {
                return Results.Problem(
                    title: "API Key Policy Denied",
                    detail: "Caller authentication context could not be resolved.",
                    statusCode: StatusCodes.Status403Forbidden);
            }

            var effectiveResource = requirement.Resource;
            if (!string.IsNullOrWhiteSpace(requirement.SubResourceRouteKey))
            {
                var subId = context.HttpContext.Request.RouteValues[requirement.SubResourceRouteKey]?.ToString();
                if (!string.IsNullOrWhiteSpace(subId))
                    effectiveResource = $"{requirement.Resource}/{subId}";
            }

            var authorizer = context.HttpContext.RequestServices.GetRequiredService<ISentinelCallAuthorizer>();
            SentinelAuthzResult decision;
            try
            {
                decision = await authorizer.AuthorizeAsync(
                    new SentinelAuthzContext(authnResult, routeAppId, effectiveResource, requirement.Action, "http"),
                    context.HttpContext.RequestAborted);
            }
            catch (Exception ex)
            {
                // Fail-closed if a custom authorizer throws
                return Results.Problem(
                    title: "Authorization Hook Failed",
                    detail: ex.Message,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            if (!decision.Allowed)
            {
                return Results.Problem(
                    title: "API Key Policy Denied",
                    detail: decision.Reason,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            return await next(context);
        }

        var tokenAppId = user.FindFirst("app_id")?.Value;

        if (string.Equals(tokenAppId, routeAppId, StringComparison.Ordinal))
        {
            // Non-API-key caller (JWT / Dev header): enforce Platform.Admin if endpoint requires it
            if (requirement is { RequirePlatformAdminForNonKeyCallers: true })
            {
                return Results.Problem(
                    title: "Platform Administrator Required",
                    detail: $"Action '{requirement.Action}' on '{requirement.Resource}' requires Platform.Admin role or a scoped App API Key with '{requirement.Resource}:{requirement.Action}'.",
                    statusCode: StatusCodes.Status403Forbidden);
            }

            return await next(context);
        }

        if (allowRegisteredM2mCallers)
        {
            var clientId = user.FindFirst("client_id")?.Value ?? user.FindFirst("azp")?.Value;
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                var m2m = await store.GetM2mClientAsync(routeAppId, clientId, context.HttpContext.RequestAborted);
                if (m2m is { Enabled: true })
                    return await next(context);
            }
        }

        return Results.Problem(
            title: "Cross-Tenant Access Denied",
            detail: $"Caller is not authorized to access application '{routeAppId}'.",
            statusCode: StatusCodes.Status403Forbidden);
    }
}
