using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Enterprise.Licensing;

public sealed record SentinelLicensePayload(
    string Org,
    DateTimeOffset ExpiresAtUtc,
    IReadOnlyList<string> Features);

/// <summary>
/// Offline-verifiable Enterprise License validator (HMAC-SHA256 signed payload).
/// Supports air-gapped Kubernetes clusters with zero external phone-home calls.
/// </summary>
public sealed class EnterpriseEditionInfo : ISentinelEditionInfo
{
    public const string DefaultDevSigningSecret = "sentinel-ee-dev-license-signing-secret-v2";

    private readonly HashSet<string> _featureSet;

    public string Edition => SentinelEditions.Enterprise;
    public string LicenseStatus { get; }
    public string? LicensedOrg { get; }
    public DateTimeOffset? LicenseExpiresAtUtc { get; }
    public IReadOnlyList<string> EnabledFeatures { get; }

    public EnterpriseEditionInfo(IConfiguration configuration, TimeProvider? clock = null)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var licenseKey = configuration["Enterprise:LicenseKey"]
                         ?? configuration["SENTINEL_ENTERPRISE_LICENSE_KEY"];
        var signingSecret = configuration["Enterprise:LicenseSigningSecret"]
                            ?? configuration["SENTINEL_LICENSE_SIGNING_SECRET"]
                            ?? DefaultDevSigningSecret;

        if (!string.IsNullOrWhiteSpace(licenseKey))
        {
            var (status, payload) = ValidateSignedLicenseKey(licenseKey.Trim(), signingSecret, now);
            LicenseStatus = status;
            LicensedOrg = payload?.Org;
            LicenseExpiresAtUtc = payload?.ExpiresAtUtc;
            EnabledFeatures = status == "valid" && payload is not null
                ? payload.Features
                : Array.Empty<string>();
        }
        else
        {
            var evalRaw = configuration["Enterprise:EvaluationMode"]
                          ?? configuration["SENTINEL_ENTERPRISE_EVALUATION_MODE"];
            var evalEnabled = string.IsNullOrWhiteSpace(evalRaw) ||
                              !evalRaw.Equals("false", StringComparison.OrdinalIgnoreCase);

            if (evalEnabled)
            {
                LicenseStatus = "evaluation";
                LicensedOrg = "Evaluation";
                LicenseExpiresAtUtc = null;
                EnabledFeatures = SentinelFeatures.AllEnterprise;
            }
            else
            {
                LicenseStatus = "unlicensed";
                LicensedOrg = null;
                LicenseExpiresAtUtc = null;
                EnabledFeatures = Array.Empty<string>();
            }
        }

        _featureSet = new HashSet<string>(EnabledFeatures, StringComparer.OrdinalIgnoreCase);
    }

    public bool IsFeatureEnabled(string feature) => _featureSet.Contains(feature);

    public static string IssueSignedLicenseKey(SentinelLicensePayload payload, string signingSecret = DefaultDevSigningSecret)
    {
        var json = JsonSerializer.Serialize(payload, JsonOpts);
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(json));
        var sigBytes = ComputeHmac(payloadB64, signingSecret);
        var sigB64 = Base64UrlEncode(sigBytes);
        return $"{payloadB64}.{sigB64}";
    }

    public static (string Status, SentinelLicensePayload? Payload) ValidateSignedLicenseKey(
        string token,
        string signingSecret,
        DateTimeOffset nowUtc)
    {
        var parts = token.Split('.');
        if (parts.Length != 2)
            return ("invalid", null);

        byte[] providedSig;
        try
        {
            providedSig = Base64UrlDecode(parts[1]);
        }
        catch
        {
            return ("invalid", null);
        }

        var expectedSig = ComputeHmac(parts[0], signingSecret);
        if (!CryptographicOperations.FixedTimeEquals(providedSig, expectedSig))
            return ("invalid", null);

        SentinelLicensePayload? payload;
        try
        {
            var json = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
            payload = JsonSerializer.Deserialize<SentinelLicensePayload>(json, JsonOpts);
        }
        catch
        {
            return ("invalid", null);
        }

        if (payload is null || string.IsNullOrWhiteSpace(payload.Org))
            return ("invalid", null);

        if (payload.ExpiresAtUtc <= nowUtc)
            return ("expired", payload);

        return ("valid", payload);
    }

    private static byte[] ComputeHmac(string payloadB64, string secret)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return hmac.ComputeHash(Encoding.UTF8.GetBytes(payloadB64));
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        return Convert.FromBase64String(padded);
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };
}
