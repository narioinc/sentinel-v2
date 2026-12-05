namespace Platform.Authz.Domain.Abstractions;

/// <summary>
/// Protocol-agnostic authentication context passed to <see cref="ISentinelCallAuthenticator"/>
/// for both HTTP REST and gRPC HTTP/2 requests.
/// </summary>
public sealed record SentinelAuthnContext(
    IReadOnlyDictionary<string, string> Headers,
    string? RouteAppId,
    string Protocol); // "http" | "grpc"

/// <summary>
/// Result returned by <see cref="ISentinelCallAuthenticator.AuthenticateAsync"/>.
/// Return <c>null</c> from <see cref="ISentinelCallAuthenticator.AuthenticateAsync"/> to abstain
/// and let Sentinel fall through to Bearer JWT / DevHeader authentication.
/// </summary>
public sealed record SentinelAuthnResult(
    bool Succeeded,
    string? PrincipalName = null,
    string? AppId = null,
    string? KeyId = null,
    bool IsPlatformAdmin = false,
    IReadOnlyDictionary<string, string>? Claims = null,
    object? CustomContext = null,
    string? FailureReason = null);

/// <summary>
/// Pluggable authentication hook allowing developers to replace or extend Sentinel's built-in
/// <c>X-Api-Key</c> authentication with custom credentials (e.g., HMAC request signatures,
/// external API gateway keys, mTLS certificates, or custom enterprise tokens).
/// Register via <c>services.AddSentinelCallAuthenticator&lt;T&gt;()</c>.
/// </summary>
public interface ISentinelCallAuthenticator
{
    string SchemeName { get; }
    Task<SentinelAuthnResult?> AuthenticateAsync(SentinelAuthnContext context, CancellationToken ct = default);
}

/// <summary>
/// Authorization context passed to <see cref="ISentinelCallAuthorizer"/> on every protected
/// HTTP and gRPC Sentinel endpoint.
/// </summary>
public sealed record SentinelAuthzContext(
    SentinelAuthnResult Caller,
    string AppId,
    string Resource, // e.g. "authorize", "policies", "policies/billing", "tenants", "entities", "roles", "audit", "keys"
    string Action,   // e.g. "check", "explain", "read", "write", "delete", "activate", "generate"
    string Protocol); // "http" | "grpc"

public sealed record SentinelAuthzResult(
    bool Allowed,
    string Reason);

/// <summary>
/// Pluggable authorization hook allowing developers to replace or extend Sentinel's built-in
/// fine-grained App API Key policy evaluator with custom authorization logic.
/// Fail-closed: returning <c>Allowed = false</c> or throwing an exception denies the request.
/// Register via <c>services.AddSentinelCallAuthorizer&lt;T&gt;()</c>.
/// </summary>
public interface ISentinelCallAuthorizer
{
    Task<SentinelAuthzResult> AuthorizeAsync(SentinelAuthzContext context, CancellationToken ct = default);
}
