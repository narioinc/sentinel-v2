using System.Net;
using Grpc.Core;

namespace Sentinel.Authz.Sdk;

public enum SentinelTransport
{
    Http,
    Grpc
}

/// <summary>
/// Configuration options for <see cref="SentinelClient"/>.
/// Switch between HTTP and gRPC by changing <see cref="Transport"/> — zero call-site changes required.
/// </summary>
/// <summary>
/// Outgoing request context passed to <see cref="SentinelClientOptions.AuthHeadersProvider"/> so
/// custom authenticators can inject rotating keys, custom header names, or HMAC request signatures.
/// </summary>
public sealed record SentinelRequestContext(
    string Method,
    string Path,
    string? Body,
    SentinelTransport Transport);

public sealed class SentinelClientOptions
{
    /// <summary>Base HTTP endpoint (e.g. "https://authz.internal:8080").</summary>
    public string Endpoint { get; set; } = "http://localhost:8080";

    /// <summary>Optional dedicated gRPC HTTP/2 endpoint (defaults to <see cref="Endpoint"/> when omitted).</summary>
    public string? GrpcEndpoint { get; set; }

    /// <summary>Transport protocol: <see cref="SentinelTransport.Http"/> or <see cref="SentinelTransport.Grpc"/>.</summary>
    public SentinelTransport Transport { get; set; } = SentinelTransport.Http;

    /// <summary>Default application ID used when calls omit an explicit appId override.</summary>
    public string? DefaultAppId { get; set; }

    /// <summary>
    /// Scoped App API Key (<c>snt_live_...</c> or BYOK external key) sent via <c>X-Api-Key</c> (HTTP) or <c>x-api-key</c> (gRPC).
    /// </summary>
    public string? ApiKey { get; set; }

    /// <summary>
    /// Optional request-aware custom authentication headers provider (for HMAC signatures, custom gateway headers,
    /// or rotating tokens paired with a server-side <c>ISentinelCallAuthenticator</c>).
    /// </summary>
    public Func<SentinelRequestContext, CancellationToken, Task<IReadOnlyDictionary<string, string>>>? AuthHeadersProvider { get; set; }

    /// <summary>Optional dynamic OIDC/JWT bearer token provider.</summary>
    public Func<CancellationToken, Task<string>>? BearerTokenProvider { get; set; }

    /// <summary>Optional Platform Administrator key (<c>X-Platform-Admin-Key</c>) for admin operations.</summary>
    public string? PlatformAdminKey { get; set; }

    /// <summary>Optional OAuth M2M Client ID header (<c>X-OAuth-Client-Id</c>) for peer-app M2M checks.</summary>
    public string? OAuthClientId { get; set; }

    /// <summary>Per-request timeout (default: 5 seconds).</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Optional custom <see cref="HttpMessageHandler"/> (useful for testing or custom TLS/mTLS).</summary>
    public HttpMessageHandler? HttpMessageHandler { get; set; }

    /// <summary>
    /// Optional <see cref="Microsoft.Extensions.Logging.ILogger"/> for structured SDK diagnostics
    /// (INFO lifecycle, WARN 4xx/slow calls, ERROR 5xx/network failures, TRACE per-call parameters &amp; latency).
    /// Automatically resolved from DI when using <c>AddSentinelClient</c>.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger? Logger { get; set; }

    /// <summary>
    /// Opt-in OpenTelemetry distributed tracing via <see cref="SentinelTelemetry.ActivitySource"/>
    /// (<c>"Sentinel.Authz.Sdk"</c>) and W3C <c>traceparent</c> propagation across HTTP and gRPC.
    /// Zero overhead when disabled (default: <c>false</c>).
    /// </summary>
    public bool EnableOpenTelemetry { get; set; } = false;

    /// <summary>
    /// Threshold above which completed PDP/control-plane requests emit a WARN log for latency investigation (default: 250ms).
    /// </summary>
    public TimeSpan SlowRequestThreshold { get; set; } = TimeSpan.FromMilliseconds(250);
}

public sealed record StoredEntityDto(
    string AppId,
    string EntityType,
    string EntityId,
    string? TenantId,
    IReadOnlyList<string> Parents,
    string AttributesJson,
    DateTimeOffset UpdatedAtUtc);

public sealed record M2mClientSummaryDto(
    string AppId,
    string OAuthClientId,
    string PrincipalType,
    string PrincipalId,
    string Description,
    bool Enabled,
    DateTimeOffset CreatedAtUtc);

public class SentinelException(string message, int? statusCode = null, Exception? inner = null)
    : Exception(message, inner)
{
    public int? StatusCode { get; } = statusCode;
}

public sealed class SentinelValidationException(string message, Exception? inner = null)
    : SentinelException(message, 422, inner);

public sealed class SentinelUnauthorizedException(string message, Exception? inner = null)
    : SentinelException(message, 401, inner);

public sealed class SentinelForbiddenException(string message, Exception? inner = null)
    : SentinelException(message, 403, inner);

public sealed class SentinelNotFoundException(string message, Exception? inner = null)
    : SentinelException(message, 404, inner);

internal static class SentinelErrorMapper
{
    public static SentinelException FromHttp(HttpStatusCode status, string body) => status switch
    {
        HttpStatusCode.Unauthorized => new SentinelUnauthorizedException(body),
        HttpStatusCode.Forbidden => new SentinelForbiddenException(body),
        HttpStatusCode.NotFound => new SentinelNotFoundException(body),
        HttpStatusCode.UnprocessableEntity or HttpStatusCode.BadRequest => new SentinelValidationException(body),
        _ => new SentinelException($"Sentinel HTTP error {(int)status}: {body}", (int)status)
    };

    public static SentinelException FromGrpc(RpcException ex) => ex.StatusCode switch
    {
        StatusCode.Unauthenticated => new SentinelUnauthorizedException(ex.Status.Detail, ex),
        StatusCode.PermissionDenied => new SentinelForbiddenException(ex.Status.Detail, ex),
        StatusCode.NotFound => new SentinelNotFoundException(ex.Status.Detail, ex),
        StatusCode.InvalidArgument => new SentinelValidationException(ex.Status.Detail, ex),
        _ => new SentinelException($"Sentinel gRPC error {ex.StatusCode}: {ex.Status.Detail}", (int)ex.StatusCode, ex)
    };
}
