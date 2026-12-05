using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Application.Services;

/// <summary>
/// Tracks whether a developer has registered custom authentication/authorization hooks.
/// </summary>
public sealed class SentinelAuthHookOptions
{
    public bool HasCustomAuthenticator { get; set; }
    public bool HasCustomAuthorizer { get; set; }
}

/// <summary>
/// Default built-in <see cref="ISentinelCallAuthenticator"/> validating <c>X-Api-Key</c>
/// (both Sentinel-issued <c>snt_live_...</c> keys and BYOK externally registered keys).
/// </summary>
public sealed class BuiltInApiKeyAuthenticator(AppKeyManagementService keyService) : ISentinelCallAuthenticator
{
    public string SchemeName => "AppApiKey";

    public async Task<SentinelAuthnResult?> AuthenticateAsync(SentinelAuthnContext context, CancellationToken ct = default)
    {
        if (!context.Headers.TryGetValue("X-Api-Key", out var suppliedKey) || string.IsNullOrWhiteSpace(suppliedKey))
            return null; // Abstain so Bearer / DevHeaders can run

        var validated = await keyService.ValidateKeyAsync(suppliedKey.Trim(), ct);
        if (validated is null)
        {
            return new SentinelAuthnResult(
                Succeeded: false,
                FailureReason: "Invalid, expired, or revoked X-Api-Key.");
        }

        return new SentinelAuthnResult(
            Succeeded: true,
            PrincipalName: $"apikey:{validated.KeyId}",
            AppId: validated.AppId,
            KeyId: validated.KeyId,
            IsPlatformAdmin: false,
            Claims: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["api_key_scope"] = validated.Scope
            },
            CustomContext: validated.Policy);
    }
}

/// <summary>
/// Default built-in <see cref="ISentinelCallAuthorizer"/> enforcing app isolation and fine-grained
/// <see cref="AppKeyPolicyDto"/> statements via <see cref="AppKeyPolicyEvaluator"/>.
/// </summary>
public sealed class BuiltInAppKeyPolicyAuthorizer : ISentinelCallAuthorizer
{
    public Task<SentinelAuthzResult> AuthorizeAsync(SentinelAuthzContext context, CancellationToken ct = default)
    {
        if (context.Caller.IsPlatformAdmin)
            return Task.FromResult(new SentinelAuthzResult(true, "Allowed via Platform.Admin."));

        if (!string.Equals(context.Caller.AppId, context.AppId, StringComparison.Ordinal))
        {
            return Task.FromResult(new SentinelAuthzResult(
                false,
                $"API key belongs to app '{context.Caller.AppId}' and cannot access app '{context.AppId}'."));
        }

        if (context.Caller.CustomContext is not AppKeyPolicyDto keyPolicy)
        {
            return Task.FromResult(new SentinelAuthzResult(
                false,
                "App API Key policy could not be resolved (fail-closed)."));
        }

        var decision = AppKeyPolicyEvaluator.Evaluate(keyPolicy, context.Resource, context.Action);
        return Task.FromResult(new SentinelAuthzResult(decision.Allowed, decision.Reason));
    }
}
