using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Diagnostics;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Api.Auth;
using Platform.Authz.Api.Endpoints;
using Platform.Authz.Api.Grpc;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Infrastructure;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
#if SENTINEL_ENTERPRISE
using Platform.Authz.Enterprise;
#endif

// Built-in zero-curl CLI healthcheck mode for distroless chiseled containers
if (args.Length > 0 && args[0] == "--healthcheck")
{
    var port = Environment.GetEnvironmentVariable("HEALTHCHECK_PORT") ?? "8080";
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
    try
    {
        var resp = await http.GetAsync($"http://127.0.0.1:{port}/healthz/ready");
        return resp.IsSuccessStatusCode ? 0 : 1;
    }
    catch
    {
        return 1;
    }
}

var builder = WebApplication.CreateBuilder(args);

// Explicitly enable HTTP/2 (h2c) on port 8081 for plaintext gRPC in containers/Kubernetes
builder.WebHost.ConfigureKestrel((context, options) =>
{
    var urls = context.Configuration["ASPNETCORE_URLS"];
    if (!string.IsNullOrWhiteSpace(urls) && urls.Contains(":8081", StringComparison.Ordinal))
    {
        options.ListenAnyIP(8080, lo => lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2);
        options.ListenAnyIP(8081, lo => lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http2);
    }
});

var serverRole = builder.Configuration["AUTHZ_SERVER_ROLE"] ?? "All"; // "All" | "DataPlane" | "ControlPlane"
bool enableDataPlane = serverRole.Equals("All", StringComparison.OrdinalIgnoreCase) ||
                       serverRole.Equals("DataPlane", StringComparison.OrdinalIgnoreCase);
bool enableControlPlane = serverRole.Equals("All", StringComparison.OrdinalIgnoreCase) ||
                          serverRole.Equals("ControlPlane", StringComparison.OrdinalIgnoreCase);

builder.Services.AddAuthzPlatformCore(builder.Configuration);
#if SENTINEL_ENTERPRISE
builder.Services.AddSentinelEnterprise(builder.Configuration);
#endif
builder.Services.AddSingleton<ReadinessGate>();
builder.Services.AddHostedService<StartupWarmupHostedService>();
builder.Services.AddGrpc(opts => opts.Interceptors.Add<GrpcAuthAndErrorInterceptor>());
builder.Services.AddGrpcReflection();
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>()
    ?? (builder.Configuration["Cors:AllowedOrigins"]?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

builder.Services.AddCors(opts =>
{
    opts.AddDefaultPolicy(policy =>
    {
        if (allowedOrigins is { Length: > 0 })
        {
            policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod().AllowCredentials();
        }
        else if (builder.Environment.IsDevelopment())
        {
            policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();
        }
        else
        {
            // Fail-closed cross-origin policy in production when Cors:AllowedOrigins is not configured
            // (same-origin requests via Nginx reverse proxy do not require CORS headers)
            policy.WithOrigins(Array.Empty<string>());
        }
    });
});

// Dual Authentication: OIDC JwtBearer + Configurable Dev/API-Key Header Scheme
var oidcAuthority = builder.Configuration["Auth:Authority"];
var authBuilder = builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = "SmartAuth";
    options.DefaultChallengeScheme = "SmartAuth";
})
.AddPolicyScheme("SmartAuth", "App API Key, OIDC Bearer, or Dev Header", opts =>
{
    opts.ForwardDefaultSelector = ctx =>
    {
        if (!string.IsNullOrWhiteSpace(ctx.Request.Headers["X-Api-Key"].FirstOrDefault()))
            return ApiKeyAuthHandler.SchemeName;

        // Explicit Service Admin Key takes precedence over any browser UserSession cookie (e.g. shared localhost ports)
        if (!string.IsNullOrWhiteSpace(ctx.Request.Headers["X-Platform-Admin-Key"].FirstOrDefault()))
            return DevHeaderAuthHandler.SchemeName;

        // Human Admin / Developer UI Session cookie
        if (!string.IsNullOrWhiteSpace(ctx.Request.Cookies[UserSessionAuthHandler.CookieName]))
            return UserSessionAuthHandler.SchemeName;

        var authHeader = ctx.Request.Headers.Authorization.FirstOrDefault();
        if (!string.IsNullOrEmpty(oauthAuthorityOrBearer(authHeader, oidcAuthority)))
            return JwtBearerDefaults.AuthenticationScheme;

        // Bearer token when no external OIDC Authority is configured -> Sentinel UserSession JWT
        if (string.IsNullOrWhiteSpace(oidcAuthority) &&
            !string.IsNullOrWhiteSpace(authHeader) &&
            authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return UserSessionAuthHandler.SchemeName;
        }

        // If a developer registered a custom ISentinelCallAuthenticator (e.g. HMAC x-request-signature,
        // x-enterprise-key, etc.) and standard admin/dev headers aren't being used, route to it!
        var hookOpts = ctx.RequestServices.GetService<SentinelAuthHookOptions>();
        if (hookOpts is { HasCustomAuthenticator: true } &&
            string.IsNullOrWhiteSpace(ctx.Request.Headers["X-Platform-Admin-Key"].FirstOrDefault()) &&
            string.IsNullOrWhiteSpace(ctx.Request.Headers["X-App-Id"].FirstOrDefault()))
        {
            return ApiKeyAuthHandler.SchemeName;
        }
        return DevHeaderAuthHandler.SchemeName;
    };
})
.AddScheme<AuthenticationSchemeOptions, ApiKeyAuthHandler>(ApiKeyAuthHandler.SchemeName, _ => { })
.AddScheme<AuthenticationSchemeOptions, UserSessionAuthHandler>(UserSessionAuthHandler.SchemeName, _ => { })
.AddScheme<AuthenticationSchemeOptions, DevHeaderAuthHandler>(DevHeaderAuthHandler.SchemeName, _ => { });

if (!string.IsNullOrWhiteSpace(oidcAuthority))
{
    authBuilder.AddJwtBearer(opts =>
    {
        opts.Authority = oidcAuthority;
        opts.Audience = builder.Configuration["Auth:Audience"];
        opts.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
    });
}
else
{
    authBuilder.AddJwtBearer();
}

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("PlatformAdminOnly", p => p.RequireRole("Platform.Admin"));

// Opt-in OpenTelemetry OTLP trace export (enabled only when OpenTelemetry:Enabled=true and OtlpEndpoint is set)
var otelEnabled = (bool.TryParse(builder.Configuration["OpenTelemetry:Enabled"], out var oe1) && oe1)
    || (bool.TryParse(builder.Configuration["OTEL_ENABLED"], out var oe2) && oe2);
var otlpEndpoint = builder.Configuration["OpenTelemetry:OtlpEndpoint"]
    ?? builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"];
if (otelEnabled && !string.IsNullOrWhiteSpace(otlpEndpoint))
{
    var otelServiceName = builder.Configuration["OpenTelemetry:ServiceName"]
        ?? builder.Configuration["OTEL_SERVICE_NAME"]
        ?? "sentinel-authz-api";
    builder.Services.AddOpenTelemetry()
        .ConfigureResource(r => r.AddService(otelServiceName, serviceVersion: SentinelTelemetry.Version))
        .WithTracing(t => t
            .AddAspNetCoreInstrumentation()
            .AddHttpClientInstrumentation()
            .AddSource(SentinelTelemetry.SourceName, "Npgsql")
            .AddOtlpExporter(o => o.Endpoint = new Uri(otlpEndpoint)))
        .WithMetrics(m => m
            .AddMeter(SentinelTelemetry.SourceName)
            .AddAspNetCoreInstrumentation()
            .AddHttpClientInstrumentation()
            .AddOtlpExporter(o => o.Endpoint = new Uri(otlpEndpoint)));
}

var app = builder.Build();

app.UseExceptionHandler(errApp =>
{
    errApp.Run(async ctx =>
    {
        var ex = ctx.Features.Get<IExceptionHandlerFeature>()?.Error;
        var (status, title, errors) = ex switch
        {
            AuthzValidationException vex => (StatusCodes.Status422UnprocessableEntity, "Validation Failed", vex.Errors),
            CrossOrgAccessException => (StatusCodes.Status403Forbidden, "Cross-Organization Access Denied", (IReadOnlyList<string>)[ex.Message]),
            UnauthorizedAccessException => (StatusCodes.Status401Unauthorized, "Unauthorized", (IReadOnlyList<string>)[ex.Message]),
            EnterpriseFeatureUnavailableException => (StatusCodes.Status402PaymentRequired, "Enterprise Feature Unavailable", (IReadOnlyList<string>)[ex.Message]),
            KeyNotFoundException => (StatusCodes.Status404NotFound, "Resource Not Found", (IReadOnlyList<string>)[ex.Message]),
            _ => (StatusCodes.Status500InternalServerError, "Internal Server Error", (IReadOnlyList<string>)[ex?.Message ?? "Unexpected error"])
        };

        ctx.Response.StatusCode = status;
        await Results.Problem(
            title: title,
            detail: ex?.Message,
            statusCode: status,
            extensions: new Dictionary<string, object?> { ["errors"] = errors }).ExecuteAsync(ctx);
    });
});

app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz/live", () => Results.Ok(new { status = "Live", role = serverRole }));
app.MapGet("/healthz/ready", (ReadinessGate gate) =>
    gate.IsReady
        ? Results.Ok(new { status = "Ready", role = serverRole })
        : Results.StatusCode(StatusCodes.Status503ServiceUnavailable));

var enableDocs = !bool.TryParse(builder.Configuration["Docs:Enabled"], out var docsFlag) || docsFlag;
if (enableDocs)
{
    app.MapOpenApi();
    app.UseSwaggerUI(opts =>
    {
        opts.SwaggerEndpoint("/openapi/v1.json", $"Sentinel Access Control (v2) API ({serverRole})");
        opts.RoutePrefix = "swagger";
        opts.DocumentTitle = "Sentinel Access Control (v2) — Swagger UI";
    });
    app.MapGrpcDocsEndpoints(serverRole);
}

app.MapGet("/api/v1/system/capabilities", (ISentinelEditionInfo edition) =>
    Results.Ok(new SystemCapabilitiesDto(
        Edition: edition.Edition,
        LicenseStatus: edition.LicenseStatus,
        LicensedOrg: edition.LicensedOrg,
        LicenseExpiresAtUtc: edition.LicenseExpiresAtUtc,
        Features: edition.EnabledFeatures)))
    .AllowAnonymous()
    .WithName("GetSystemCapabilities");

var (authGroup, orgGroup) = app.MapAuthAndOrgEndpoints();

if (enableControlPlane)
{
    app.MapControlPlaneEndpoints();
    app.MapAgentMeshEndpoints();
    app.MapGrpcService<AuthzControlPlaneGrpcService>();
    app.MapGrpcService<AuthzAdminGrpcService>();
}

#if SENTINEL_ENTERPRISE
var enterpriseAppGroup = enableControlPlane
    ? app.MapGroup("/api/v1/apps/{appId}")
        .RequireAuthorization()
        .AddEndpointFilter(new AppScopeEndpointFilter(app.Services.GetRequiredService<IAuthzStore>()))
    : null;

app.MapSentinelEnterpriseEndpoints(new EnterpriseRouteHost(
    AuthGroup: authGroup,
    OrgGroup: orgGroup,
    AppGroup: enterpriseAppGroup,
    ApplyKeyPermission: (b, res, act, sub, adminOnly) => b.RequireKeyPermission(res, act, sub, adminOnly),
    SetSessionCookie: AuthAndOrgEndpoints.SetSessionCookie,
    SanitizeLocalReturnUrl: AuthAndOrgEndpoints.SanitizeLocalReturnUrl,
    EnsureAppsBelongToOrgAsync: AuthAndOrgEndpoints.EnsureAppsBelongToOrgAsync));
#endif

if (enableDataPlane)
{
    app.MapDataPlaneEndpoints();
    app.MapGrpcService<AuthzGrpcService>();
    app.MapGrpcService<AuthzDataPlaneGrpcService>();
    app.MapGrpcService<AuthzPlaygroundGrpcService>();
}

if (enableDocs && (enableDataPlane || enableControlPlane))
    app.MapGrpcReflectionService();

app.Run();
return 0;

static string? oauthAuthorityOrBearer(string? authHeader, string? authority) =>
    !string.IsNullOrWhiteSpace(authority) && authHeader?.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) == true
        ? "Bearer"
        : null;

public sealed class ReadinessGate
{
    public volatile bool IsReady;
}

public sealed class StartupWarmupHostedService(
    IAuthzStore store,
    IOrgIdentityStore orgStore,
    IdentityCryptoAndTotpService crypto,
    TimeProvider clock,
    PolicyLifecycleService lifecycle,
    PrincipalManagementService principals,
    TenantPolicyCache cache,
    ReadinessGate gate,
    IConfiguration configuration,
    ILogger<StartupWarmupHostedService> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken ct)
    {
        await store.InitializeAsync(ct);

        var seedDemo = !bool.TryParse(configuration["SeedDemoData"], out var s) || s;
        if (seedDemo)
        {
            await DemoDataSeeder.SeedSentinelMockOrgAsync(orgStore, crypto, clock, ct);
            await DemoDataSeeder.SeedIfEmptyAsync(store, lifecycle, principals, ct);
        }

        await cache.WarmupAllActiveBundlesAsync(ct);
        gate.IsReady = true;
        logger.LogInformation("Authorization service ready; active tenant policy bundles pre-warmed.");
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}

public partial class Program;
