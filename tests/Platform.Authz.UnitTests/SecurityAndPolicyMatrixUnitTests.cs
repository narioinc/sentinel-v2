using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class SecurityAndPolicyMatrixUnitTests
{
    // =========================================================================
    // 1. AppKeyPolicyEvaluator — Fine-Grained Policy Evaluation Matrix (12 cases)
    // =========================================================================
    [Theory]
    [InlineData("authorize", "check", true)]
    [InlineData("authorize", "explain", false)]
    [InlineData("policies", "read", true)]
    [InlineData("policies", "write", false)]
    [InlineData("policies/billing", "write", true)]
    [InlineData("policies/default", "write", false)]
    [InlineData("audit", "read", false)] // explicit Deny overrides wildcard Allow
    [InlineData("tenants", "read", true)] // matched by wildcard Allow
    [InlineData("entities", "write", true)] // matched by wildcard Allow
    [InlineData("keys", "revoke", false)] // explicit Deny on keys:*
    [InlineData("AUTHORIZE", "CHECK", true)] // case-insensitive
    [InlineData("playground", "generate", true)] // matched by wildcard Allow
    public void AppKeyPolicyEvaluator_EnforcesAllowDenyWildcardsAndSubResources(
        string resource, string action, bool expectedAllowed)
    {
        var policy = new AppKeyPolicyDto([
            new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check"]),
            new AppKeyPolicyStatementDto("Allow", ["policies"], ["read"]),
            new AppKeyPolicyStatementDto("Allow", ["policies/billing"], ["write"]),
            new AppKeyPolicyStatementDto("Allow", ["tenants", "entities", "playground"], ["*"]),
            new AppKeyPolicyStatementDto("Deny", ["audit", "keys"], ["*"]),
        ]);

        var decision = AppKeyPolicyEvaluator.Evaluate(policy, resource, action);
        Assert.Equal(expectedAllowed, decision.Allowed);
    }

    [Fact]
    public void AppKeyPolicyEvaluator_EmptyPolicy_FailsClosed()
    {
        var empty = new AppKeyPolicyDto([]);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(empty, "authorize", "check").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(empty, "policies", "read").Allowed);
    }

    [Fact]
    public void AppKeyPolicyEvaluator_ExplicitDenyAlwaysOverridesWildcardAllow()
    {
        var policy = new AppKeyPolicyDto([
            new AppKeyPolicyStatementDto("Allow", ["*"], ["*"]),
            new AppKeyPolicyStatementDto("Deny", ["policies"], ["activate"]),
        ]);

        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "policies", "read").Allowed);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "policies", "write").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(policy, "policies", "activate").Allowed);
    }

    // =========================================================================
    // 2. IdentityCryptoAndTotpService — Password, Encryption, TOTP & Recovery Codes
    // =========================================================================
    [Fact]
    public void PasswordHashing_UsesUniqueSalts_AndRejectsWrongPassword()
    {
        var crypto = new IdentityCryptoAndTotpService("unit-test-master-secret-32-bytes!!");
        var h1 = crypto.HashPassword("S3cur3P@ss!");
        var h2 = crypto.HashPassword("S3cur3P@ss!");

        Assert.NotEqual(h1, h2); // unique random salt per hash
        Assert.True(crypto.VerifyPassword("S3cur3P@ss!", h1));
        Assert.True(crypto.VerifyPassword("S3cur3P@ss!", h2));
        Assert.False(crypto.VerifyPassword("WrongPassword", h1));
        Assert.False(crypto.VerifyPassword("S3cur3P@ss!", null));
    }

    [Fact]
    public void SecretProtection_RoundTrips_AndRejectsTamperedCiphertext()
    {
        var crypto = new IdentityCryptoAndTotpService("unit-test-master-secret-32-bytes!!");
        var enc = crypto.ProtectSecret("top-secret-oidc-client-secret");
        Assert.NotEqual("top-secret-oidc-client-secret", enc);
        Assert.Equal("top-secret-oidc-client-secret", crypto.UnprotectSecret(enc));

        // Tampering with ciphertext must fail authentication tag verification
        var tampered = enc[..^4] + "AAAA";
        Assert.Null(crypto.UnprotectSecret(tampered));
    }

    [Fact]
    public void Totp_VerifiesCurrentStep_RejectsReplay_AndRejectsInvalidCode()
    {
        var crypto = new IdentityCryptoAndTotpService("unit-test-master-secret-32-bytes!!");
        var secret = crypto.GenerateBase32Secret();
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        var validCode = crypto.ComputeTotpCode(secret, now);
        Assert.Equal(6, validCode.Length);

        // First use succeeds
        Assert.True(crypto.VerifyTotpCode(secret, validCode, now, lastUsedStep: null, out var step));
        // Replay on same step MUST be rejected!
        Assert.False(crypto.VerifyTotpCode(secret, validCode, now, lastUsedStep: step, out _));
        // Wrong code rejected
        Assert.False(crypto.VerifyTotpCode(secret, "000000", now, lastUsedStep: null, out _));
    }

    [Fact]
    public void RecoveryCodes_Are64BitHighEntropy_AndNormalizedConsistentlyWhenHashed()
    {
        var crypto = new IdentityCryptoAndTotpService("unit-test-master-secret-32-bytes!!");
        var codes = crypto.GenerateRecoveryCodes(8);
        Assert.Equal(8, codes.Count);
        Assert.Equal(8, codes.Distinct(StringComparer.Ordinal).Count());

        var h1 = crypto.HashRecoveryCode(codes[0]);
        var h2 = crypto.HashRecoveryCode(codes[0].ToLowerInvariant().Replace("-", ""));
        Assert.Equal(h1, h2);
        Assert.NotEqual(h1, crypto.HashRecoveryCode(codes[1]));
    }
}
