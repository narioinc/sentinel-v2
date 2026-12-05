using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Application.Services;

public sealed record AppKeyPolicyDecision(
    bool Allowed,
    string Reason);

/// <summary>
/// Evaluates and validates fine-grained App API Key policies controlling access to Sentinel service
/// resources (<c>authorize</c>, <c>policies</c>, <c>tenants</c>, <c>entities</c>, <c>roles</c>, <c>audit</c>, <c>keys</c>)
/// and actions (<c>check</c>, <c>explain</c>, <c>read</c>, <c>write</c>, <c>delete</c>, <c>activate</c>, <c>generate</c>).
/// Semantics: fail-closed (explicit Deny overrides Allow; default Deny).
/// </summary>
public static class AppKeyPolicyEvaluator
{
    public static readonly string[] SupportedResources =
    [
        "authorize",
        "policies",
        "tenants",
        "entities",
        "roles",
        "audit",
        "keys",
        "*"
    ];

    public static readonly string[] SupportedActions =
    [
        "check",
        "explain",
        "read",
        "write",
        "delete",
        "activate",
        "generate",
        "*"
    ];

    public static (string ScopeLabel, AppKeyPolicyDto Policy) ResolveAndValidatePolicy(
        string? scopePreset,
        AppKeyPolicyDto? explicitPolicy)
    {
        if (explicitPolicy is not null)
        {
            var normalized = ValidateAndNormalize(explicitPolicy);
            var label = string.IsNullOrWhiteSpace(scopePreset) ? "Custom" : scopePreset.Trim();
            return (label, normalized);
        }

        var preset = string.IsNullOrWhiteSpace(scopePreset) ? "FullAppAccess" : scopePreset.Trim();
        return preset.ToLowerInvariant() switch
        {
            "authorizeonly" => (
                "AuthorizeOnly",
                new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"])
                ])),
            "readonly" => (
                "ReadOnly",
                new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"]),
                    new AppKeyPolicyStatementDto("Allow", ["policies", "tenants", "entities", "roles", "audit"], ["read"])
                ])),
            "policypublisher" => (
                "PolicyPublisher",
                new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["policies", "entities"], ["read", "write", "generate"])
                ])),
            "fullappaccess" => (
                "FullAppAccess",
                new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["*"], ["*"])
                ])),
            _ => throw new AuthzValidationException(
                $"Unknown API key scope preset '{preset}'. Use 'AuthorizeOnly', 'ReadOnly', 'PolicyPublisher', 'FullAppAccess', or supply an explicit 'policy'.")
        };
    }

    public static AppKeyPolicyDto ValidateAndNormalize(AppKeyPolicyDto policy)
    {
        if (policy.Statements is null || policy.Statements.Count == 0)
            throw new AuthzValidationException("App API key policy must contain at least one statement.");

        var normalizedStatements = new List<AppKeyPolicyStatementDto>(policy.Statements.Count);
        foreach (var stmt in policy.Statements)
        {
            var effect = stmt.Effect?.Trim();
            if (!string.Equals(effect, "Allow", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(effect, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                throw new AuthzValidationException(
                    $"Invalid policy statement effect '{stmt.Effect}'. Must be 'Allow' or 'Deny'.");
            }

            var resources = stmt.Resources?
                .Select(r => r?.Trim())
                .Where(r => !string.IsNullOrWhiteSpace(r))
                .Select(r => r!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList() ?? [];

            if (resources.Count == 0)
                throw new AuthzValidationException("Each policy statement must specify at least one resource.");

            var actions = stmt.Actions?
                .Select(a => a?.Trim())
                .Where(a => !string.IsNullOrWhiteSpace(a))
                .Select(a => a!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList() ?? [];

            if (actions.Count == 0)
                throw new AuthzValidationException("Each policy statement must specify at least one action.");

            normalizedStatements.Add(new AppKeyPolicyStatementDto(
                Effect: string.Equals(effect, "Deny", StringComparison.OrdinalIgnoreCase) ? "Deny" : "Allow",
                Resources: resources,
                Actions: actions));
        }

        return new AppKeyPolicyDto(normalizedStatements);
    }

    public static AppKeyPolicyDecision Evaluate(AppKeyPolicyDto policy, string resource, string action)
    {
        if (policy.Statements is null || policy.Statements.Count == 0)
            return new AppKeyPolicyDecision(false, $"API key policy has no statements; denied '{action}' on '{resource}'.");

        var hasAllow = false;

        foreach (var stmt in policy.Statements)
        {
            if (!MatchesAnyResource(stmt.Resources, resource))
                continue;

            if (!MatchesAnyAction(stmt.Actions, resource, action))
                continue;

            if (string.Equals(stmt.Effect, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                return new AppKeyPolicyDecision(
                    false,
                    $"API key policy explicitly denies action '{action}' on resource '{resource}'.");
            }

            if (string.Equals(stmt.Effect, "Allow", StringComparison.OrdinalIgnoreCase))
            {
                hasAllow = true;
            }
        }

        return hasAllow
            ? new AppKeyPolicyDecision(true, $"Allowed '{action}' on '{resource}'.")
            : new AppKeyPolicyDecision(false, $"API key policy does not permit action '{action}' on resource '{resource}'.");
    }

    private static bool MatchesAnyResource(IReadOnlyList<string> patterns, string targetResource)
    {
        foreach (var pattern in patterns)
        {
            if (pattern == "*")
                return true;

            if (string.Equals(pattern, targetResource, StringComparison.OrdinalIgnoreCase))
                return true;

            // Prefix wildcard: "policies/*" matches "policies" and "policies/billing"
            if (pattern.EndsWith("/*", StringComparison.Ordinal))
            {
                var basePrefix = pattern[..^2];
                if (string.Equals(targetResource, basePrefix, StringComparison.OrdinalIgnoreCase) ||
                    targetResource.StartsWith(basePrefix + "/", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            // Parent resource covers sub-resources: "policies" matches "policies/billing"
            if (!pattern.Contains('/') &&
                targetResource.StartsWith(pattern + "/", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesAnyAction(IReadOnlyList<string> patterns, string targetResource, string targetAction)
    {
        var baseResource = targetResource.Split('/')[0];
        var qualifiedTarget = $"{baseResource}:{targetAction}";

        foreach (var pattern in patterns)
        {
            if (pattern == "*")
                return true;

            if (string.Equals(pattern, targetAction, StringComparison.OrdinalIgnoreCase))
                return true;

            // Also accept qualified "resource:action" or "resource:*" shorthand
            if (string.Equals(pattern, qualifiedTarget, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(pattern, $"{baseResource}:*", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
