using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel.Authz.Sdk;

public sealed class DelegationException(string message) : Exception(message);

/// <summary>
/// Cryptographically signed Agent-to-Agent delegation chain helper for Sentinel Agent Mesh.
/// Enforces strict scope attenuation, hop depth limits, and cycle detection across agent hops.
/// </summary>
public sealed record AgentDelegationChain(
    [property: JsonPropertyName("root_principal")] string RootPrincipal,
    [property: JsonPropertyName("origin_role")] string OriginRole,
    [property: JsonPropertyName("tenant_id")] string TenantId,
    [property: JsonPropertyName("workflow_id")] string WorkflowId,
    [property: JsonPropertyName("delegation_depth")] int DelegationDepth,
    [property: JsonPropertyName("max_depth")] int MaxDepth,
    [property: JsonPropertyName("agent_chain")] IReadOnlyList<string> AgentChain,
    [property: JsonPropertyName("allowed_scopes")] IReadOnlyList<string> AllowedScopes,
    [property: JsonPropertyName("hitl_approved")] bool HitlApproved,
    [property: JsonPropertyName("expires_at_unix")] long ExpiresAtUnix)
{
    public const string HeaderName = "X-Sentinel-Delegation";
    public const string ActivitySourceName = "Sentinel.Authz.Sdk.Delegation";

    private static readonly ActivitySource DelegationActivitySource = new(ActivitySourceName, "2.5.0");

    private static void TagActivity(Activity? activity, AgentDelegationChain chain)
    {
        if (activity is null) return;
        activity.SetTag("sentinel.delegation.depth", chain.DelegationDepth);
        activity.SetTag("sentinel.delegation.max_depth", chain.MaxDepth);
        activity.SetTag("sentinel.delegation.root_principal", chain.RootPrincipal);
        activity.SetTag("sentinel.delegation.workflow_id", chain.WorkflowId);
        activity.SetTag("sentinel.delegation.tenant_id", chain.TenantId);
        activity.SetTag("sentinel.delegation.hitl_approved", chain.HitlApproved);
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    public static AgentDelegationChain Start(
        string rootPrincipal,
        string originRole,
        string tenantId,
        string workflowId,
        IEnumerable<string>? allowedScopes = null,
        int maxDepth = 3,
        int ttlSeconds = 900,
        bool hitlApproved = false)
    {
        if (string.IsNullOrWhiteSpace(rootPrincipal))
            throw new DelegationException("rootPrincipal is required.");
        if (maxDepth < 1)
            throw new DelegationException("maxDepth must be >= 1.");

        var scopes = (allowedScopes ?? ["order_work", "get_update", "check_completion", "invoke_tool"])
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        return new AgentDelegationChain(
            RootPrincipal: rootPrincipal.Trim(),
            OriginRole: originRole.Trim(),
            TenantId: tenantId.Trim(),
            WorkflowId: workflowId.Trim(),
            DelegationDepth: 0,
            MaxDepth: maxDepth,
            AgentChain: [],
            AllowedScopes: scopes,
            HitlApproved: hitlApproved,
            ExpiresAtUnix: DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Math.Max(30, ttlSeconds));
    }

    public AgentDelegationChain NextHop(
        string callingAgentId,
        IEnumerable<string>? attenuateScopes = null,
        bool? hitlApproved = null)
    {
        var agent = callingAgentId?.Trim() ?? "";
        if (string.IsNullOrEmpty(agent))
            throw new DelegationException("callingAgentId is required.");

        if (AgentChain.Contains(agent, StringComparer.Ordinal))
            throw new DelegationException($"Agent invocation loop detected: '{agent}' already exists in agent_chain.");

        var nextDepth = DelegationDepth + 1;
        if (nextDepth > MaxDepth)
            throw new DelegationException($"Delegation depth {nextDepth} exceeds max_depth {MaxDepth}.");

        IReadOnlyList<string> nextScopes;
        if (attenuateScopes is not null)
        {
            var requested = attenuateScopes.ToHashSet(StringComparer.Ordinal);
            nextScopes = AllowedScopes.Where(s => requested.Contains(s)).ToArray();
        }
        else
        {
            nextScopes = AllowedScopes.ToArray();
        }

        return this with
        {
            DelegationDepth = nextDepth,
            AgentChain = [.. AgentChain, agent],
            AllowedScopes = nextScopes,
            HitlApproved = hitlApproved is null ? HitlApproved : (HitlApproved || hitlApproved.Value)
        };
    }

    public string Sign(string secret) => Sign(Encoding.UTF8.GetBytes(secret));

    public string Sign(byte[] secret)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(this, JsonOpts);
        var payloadB64 = Base64UrlEncode(json);
        var sig = HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(payloadB64));
        return $"{payloadB64}.{Base64UrlEncode(sig)}";
    }

    public Dictionary<string, string> ToHeaders(string secret) =>
        new(StringComparer.OrdinalIgnoreCase) { [HeaderName] = Sign(secret) };

    public static AgentDelegationChain Verify(string token, string secret, long? nowUnix = null) =>
        Verify(token, Encoding.UTF8.GetBytes(secret), nowUnix);

    public static AgentDelegationChain Verify(string token, byte[] secret, long? nowUnix = null)
    {
        var parts = (token ?? "").Trim().Split('.');
        if (parts.Length != 2)
            throw new DelegationException("Malformed X-Sentinel-Delegation token.");

        byte[] providedSig;
        try
        {
            providedSig = Base64UrlDecode(parts[1]);
        }
        catch (Exception ex)
        {
            throw new DelegationException($"Malformed delegation signature: {ex.Message}");
        }

        var expectedSig = HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(parts[0]));
        if (!CryptographicOperations.FixedTimeEquals(providedSig, expectedSig))
            throw new DelegationException("Invalid X-Sentinel-Delegation HMAC-SHA256 signature.");

        AgentDelegationChain? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<AgentDelegationChain>(Base64UrlDecode(parts[0]), JsonOpts);
        }
        catch (Exception ex)
        {
            throw new DelegationException($"Malformed delegation payload JSON: {ex.Message}");
        }

        if (parsed is null)
            throw new DelegationException("Malformed delegation payload JSON.");

        var now = nowUnix ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (parsed.ExpiresAtUnix > 0 && now > parsed.ExpiresAtUnix)
            throw new DelegationException("X-Sentinel-Delegation token has expired.");

        if (parsed.DelegationDepth > parsed.MaxDepth)
            throw new DelegationException($"Delegation depth {parsed.DelegationDepth} exceeds max_depth {parsed.MaxDepth}.");

        using var activity = DelegationActivitySource.StartActivity("sentinel.sdk.delegation.verify");
        TagActivity(activity, parsed);
        return parsed;
    }

    public static AgentDelegationChain FromHeaders(IDictionary<string, string> headers, string secret)
    {
        foreach (var kv in headers)
        {
            if (string.Equals(kv.Key, HeaderName, StringComparison.OrdinalIgnoreCase))
                return Verify(kv.Value, secret);
        }
        throw new DelegationException($"Missing {HeaderName} header.");
    }

    public Dictionary<string, object?> ToSentinelContext(bool delegationSigned = true)
    {
        TagActivity(Activity.Current, this);
        return new()
        {
            ["workflow_id"] = WorkflowId,
            ["delegation_depth"] = (long)DelegationDepth,
            ["origin_role"] = OriginRole,
            ["hitl_approved"] = HitlApproved,
            ["delegation_signed"] = delegationSigned,
            ["root_principal"] = RootPrincipal,
            ["agent_chain"] = AgentChain.ToArray(),
            ["allowed_scopes"] = AllowedScopes.ToArray()
        };
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
