using Microsoft.Extensions.Time.Testing;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Infrastructure.Persistence;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class OrgIdentityAnd2faTests
{
    [Fact]
    public async Task Bootstrap_Password_Totp2fa_RecoveryCodes_AccessPolicies_And_FederatedOidc_Work()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 8, 1, 10, 0, 0, TimeSpan.Zero));
        var store = new InMemoryOrgIdentityStore();
        var crypto = new IdentityCryptoAndTotpService("unit-test-signing-key-32-chars-min!");
        var svc = new OrgIdentityService(store, crypto, clock);

        // 1. Before bootstrap
        Assert.False((await svc.GetBootstrapStatusAsync()).Initialized);

        // 2. Bootstrap creates org + initial Admin + default Developer Access Policy
        var boot = await svc.BootstrapOrganizationAsync(new BootstrapOrganizationRequest(
            "Acme Corp", "alice_admin", "alice@acme.io", "Alice Admin", "StrongPass!2026"));
        Assert.True(boot.Authenticated);
        Assert.Equal("Admin", boot.User!.Role);

        // Second bootstrap blocked
        await Assert.ThrowsAsync<AuthzValidationException>(() => svc.BootstrapOrganizationAsync(
            new BootstrapOrganizationRequest("Dup", "bob", "bob@acme.io", "Bob", "StrongPass!2026")));

        // Last Admin protection: cannot demote or disable the only Admin
        await Assert.ThrowsAsync<AuthzValidationException>(() => svc.UpdateUserAsync(
            "alice_admin", new UpdateOrgUserRequest(Role: "Developer"), "alice_admin"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => svc.UpdateUserAsync(
            "alice_admin", new UpdateOrgUserRequest(Status: "Disabled"), "alice_admin"));

        // 3. Admin adds a second Admin -> now original Admin can be updated cleanly
        var admin2 = await svc.CreateUserAsync(new CreateOrgUserRequest(
            "bob_admin", "bob@acme.io", "Bob Admin", "Admin", "BobPass!2026"), "alice_admin");
        Assert.Equal("Admin", admin2.Role);

        // 4. Optional TOTP 2FA enrollment + 2FA login + replay protection + recovery code
        var enroll = await svc.BeginTwoFactorEnrollmentAsync("alice_admin");
        Assert.Contains("otpauth://totp/", enroll.OtpAuthUri);
        Assert.Contains(" ", enroll.FormattedManualKey);

        var code1 = crypto.ComputeTotpCode(enroll.ManualEntryKey, clock.GetUtcNow());
        var confirm = await svc.ConfirmTwoFactorEnrollmentAsync("alice_admin", new ConfirmTwoFactorRequest(code1));
        Assert.True(confirm.Enabled);
        Assert.Equal(8, confirm.RecoveryCodes.Count);

        // Login with email now requires 2FA
        var loginStep1 = await svc.LoginAsync(new LoginRequest("alice@acme.io", "StrongPass!2026"));
        Assert.False(loginStep1.Authenticated);
        Assert.True(loginStep1.MfaRequired);
        Assert.NotNull(loginStep1.MfaChallengeToken);

        // Same TOTP step rejected (replay protection); advancing 30s succeeds
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            svc.VerifyTwoFactorLoginAsync(new VerifyTwoFactorLoginRequest(loginStep1.MfaChallengeToken!, code1)));

        clock.Advance(TimeSpan.FromSeconds(30));
        var code2 = crypto.ComputeTotpCode(enroll.ManualEntryKey, clock.GetUtcNow());
        var loginStep2 = await svc.VerifyTwoFactorLoginAsync(new VerifyTwoFactorLoginRequest(loginStep1.MfaChallengeToken!, code2));
        Assert.True(loginStep2.Authenticated);
        Assert.Equal("alice_admin", loginStep2.User!.UserId);

        // Single-use recovery code also works once and cannot be reused
        var loginStep3 = await svc.LoginAsync(new LoginRequest("alice_admin", "StrongPass!2026"));
        var recoveryLogin = await svc.VerifyTwoFactorLoginAsync(new VerifyTwoFactorLoginRequest(loginStep3.MfaChallengeToken!, confirm.RecoveryCodes[0]));
        Assert.True(recoveryLogin.Authenticated);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            svc.VerifyTwoFactorLoginAsync(new VerifyTwoFactorLoginRequest(loginStep3.MfaChallengeToken!, confirm.RecoveryCodes[0])));

        // 5. Federated OIDC provider (Okta) + JIT provisioning with group mapping -> Sentinel Access Policy
        await svc.UpsertOidcProviderAsync(new UpsertOidcProviderRequest(
            ProviderId: "okta-corp",
            DisplayName: "Continue with Okta",
            ProviderType: "Okta",
            IssuerUrl: "https://acme.okta.com/oauth2/default",
            ClientId: "okta_client_1",
            ClientSecret: "okta_secret_xyz",
            AutoProvisionUsers: true,
            DefaultAppIds: ["app_orders"],
            DefaultAccessPolicyIds: [OrgIdentityService.DefaultDeveloperAccessPolicyId],
            GroupClaimName: "groups",
            GroupMappings: new Dictionary<string, OidcGroupMappingDto>
            {
                ["checkout-devs"] = new("Developer", ["app_checkout"], [OrgIdentityService.DefaultDeveloperAccessPolicyId])
            }));

        var loaded = await svc.GetOidcProviderForLoginAsync("okta-corp");
        Assert.NotNull(loaded);
        Assert.Equal("okta_secret_xyz", loaded!.Value.ClientSecret);

        var fedLogin = await svc.CompleteFederatedLoginAsync(
            loaded.Value.Provider, "okta_sub_991", "dev.sam@acme.io", "Sam Dev", ["checkout-devs"]);
        Assert.True(fedLogin.Authenticated);
        Assert.Equal("Developer", fedLogin.User!.Role);
        Assert.Contains("app_orders", fedLogin.User.AssignedAppIds);
        Assert.Contains("app_checkout", fedLogin.User.AssignedAppIds);
        Assert.NotNull(fedLogin.User.EffectiveAccessPolicy);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(fedLogin.User.EffectiveAccessPolicy!, "policies", "activate").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(fedLogin.User.EffectiveAccessPolicy!, "keys", "write").Allowed);
    }
}
