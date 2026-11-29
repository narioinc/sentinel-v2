using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Auth;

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
/// Enforces tenant isolation on /api/v1/apps/{appId}/* endpoints:
/// - Platform.Admin can access any app.
/// - An app token with claim app_id == {appId} can access its own app.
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

        var tokenAppId = user.FindFirst("app_id")?.Value;
        if (string.Equals(tokenAppId, routeAppId, StringComparison.Ordinal))
            return await next(context);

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
