using System.Collections.Concurrent;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Infrastructure.Persistence;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class AppKeyAndSecretStorageTests
{
    /// <summary>
    /// Example developer-extended pluggable secret storage provider (simulating HashiCorp Vault / AWS Secrets Manager / Azure Key Vault)
    /// implementing only the Read/Write/Delete/List primitives of ISecretStorageProvider.
    /// </summary>
    private sealed class CustomVaultSecretStorageProvider : ISecretStorageProvider
    {
        private readonly ConcurrentDictionary<string, SecretEnvelope> _vault = new(StringComparer.Ordinal);
        public string ProviderName => "CustomVaultMock";
        public int WriteCalls { get; private set; }
        public int ReadCalls { get; private set; }

        public Task WriteAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default)
        {
            WriteCalls++;
            _vault[keyPath] = envelope;
            return Task.CompletedTask;
        }

        public Task<SecretEnvelope?> ReadAsync(string keyPath, CancellationToken ct = default)
        {
            ReadCalls++;
            return Task.FromResult(_vault.TryGetValue(keyPath, out var env) ? env : null);
        }

        public Task<bool> DeleteAsync(string keyPath, CancellationToken ct = default) =>
            Task.FromResult(_vault.TryRemove(keyPath, out _));

        public Task<IReadOnlyList<SecretEnvelope>> ListAsync(string keyPathPrefix, CancellationToken ct = default)
        {
            IReadOnlyList<SecretEnvelope> list = _vault
                .Where(kv => kv.Key.StartsWith(keyPathPrefix, StringComparison.Ordinal))
                .Select(kv => kv.Value)
                .ToList();
            return Task.FromResult(list);
        }

        public SecretEnvelope? InspectRaw(string keyPath) =>
            _vault.TryGetValue(keyPath, out var env) ? env : null;
    }

    private sealed class FakeTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _now = initialUtc;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
        public override DateTimeOffset GetUtcNow() => _now;
    }

    [Fact]
    public async Task PluggableSecretStorageProvider_Handles_Full_Key_Lifecycle_Without_Storing_Plaintext()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        var store = new InMemoryAuthzStore(clock);
        await store.RegisterAppAsync(new RegisterAppRequest("app_vault_demo", "VaultDemo", "Vault Demo", null));

        var customVault = new CustomVaultSecretStorageProvider();
        var service = new AppKeyManagementService(store, customVault, clock);

        var created = await service.CreateKeyAsync(
            "app_vault_demo",
            new CreateAppKeyRequest(
                Name: "vault-backed-sdk-key",
                LifetimeMinutes: 60,
                Policy: new AppKeyPolicyDto([
                    new AppKeyPolicyStatementDto("Allow", ["authorize", "policies/billing"], ["check", "read"])
                ])),
            actor: "alice@corp.local");

        Assert.StartsWith("snt_live_", created.PlainTextKey);
        Assert.Equal("CustomVaultMock", created.Metadata.StorageProvider);
        Assert.Equal(1, customVault.WriteCalls);

        // Verify plaintext secret is NEVER persisted in the underlying secret store
        var raw = customVault.InspectRaw($"apps/app_vault_demo/api-keys/{created.Metadata.KeyId}");
        Assert.NotNull(raw);
        Assert.DoesNotContain(created.PlainTextKey, raw!.SecretHash, StringComparison.Ordinal);
        Assert.DoesNotContain(created.PlainTextKey, string.Join(" ", raw.Metadata.Values), StringComparison.Ordinal);

        // Validate key succeeds while active
        var validated = await service.ValidateKeyAsync(created.PlainTextKey);
        Assert.NotNull(validated);
        Assert.Equal("app_vault_demo", validated!.AppId);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(validated.Policy, "policies/billing", "read").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(validated.Policy, "policies/other", "read").Allowed);

        // Advancing clock past 60 minutes expires the key automatically
        clock.Advance(TimeSpan.FromMinutes(61));
        Assert.Null(await service.ValidateKeyAsync(created.PlainTextKey));

        var listed = await service.ListKeysAsync("app_vault_demo");
        Assert.Single(listed);
        Assert.Equal("Expired", listed[0].Status);
    }

    [Fact]
    public void FineGrainedKeyPolicy_ExplicitDenyOverridesAllow_And_SupportsSubResources()
    {
        var policy = AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([
            new AppKeyPolicyStatementDto("Allow", ["policies", "authorize"], ["read", "write", "check"]),
            new AppKeyPolicyStatementDto("Deny", ["policies/restricted"], ["write"]),
            new AppKeyPolicyStatementDto("Deny", ["keys"], ["*"])
        ]));

        // Allowed by parent resource
        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "policies", "read").Allowed);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "policies/default", "write").Allowed);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "authorize", "check").Allowed);

        // Explicit Deny on sub-resource overrides parent Allow
        Assert.False(AppKeyPolicyEvaluator.Evaluate(policy, "policies/restricted", "write").Allowed);
        Assert.True(AppKeyPolicyEvaluator.Evaluate(policy, "policies/restricted", "read").Allowed);

        // Default Deny for unspecified resources/actions
        Assert.False(AppKeyPolicyEvaluator.Evaluate(policy, "tenants", "read").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(policy, "policies/default", "activate").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(policy, "keys", "read").Allowed);
    }

    [Fact]
    public async Task ByokExternalApiKey_SupportsRawAndPreHashed_And_Revocation()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        var store = new InMemoryAuthzStore(clock);
        await store.RegisterAppAsync(new RegisterAppRequest("app_byok", "ByokApp", "BYOK Demo", null));

        var vault = new CustomVaultSecretStorageProvider();
        var service = new AppKeyManagementService(store, vault, clock);

        // 1. Register raw external key (e.g. issued by Apigee / Kong)
        var externalRawKey = "apigee_prod_9b4f2a7c8d1e30567890abcdef123456";
        var meta = await service.RegisterExternalKeyAsync(
            "app_byok",
            new RegisterExternalAppKeyRequest(
                Name: "apigee-gateway-key",
                ExternalKeyOrHash: externalRawKey,
                IsPreHashed: false,
                ExternalKeyId: "ext_apigee_01",
                LifetimeMinutes: 120,
                Scope: "AuthorizeOnly"),
            actor: "admin@corp.local");

        Assert.Equal("ext_apigee_01", meta.KeyId);
        Assert.Equal("Active", meta.Status);

        var validated = await service.ValidateKeyAsync(externalRawKey);
        Assert.NotNull(validated);
        Assert.Equal("app_byok", validated!.AppId);
        Assert.Equal("ext_apigee_01", validated.KeyId);

        // 2. Revoking immediately invalidates the BYOK hash pointer
        Assert.True(await service.RevokeKeyAsync("app_byok", "ext_apigee_01"));
        Assert.Null(await service.ValidateKeyAsync(externalRawKey));

        // 3. Register pre-hashed SHA-256 external key (plaintext never sent to Sentinel)
        var rawKey2 = "kong_secret_token_99887766554433221100";
        var preHash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(rawKey2)));
        var meta2 = await service.RegisterExternalKeyAsync(
            "app_byok",
            new RegisterExternalAppKeyRequest(
                Name: "kong-prehashed-key",
                ExternalKeyOrHash: preHash,
                IsPreHashed: true,
                LifetimeMinutes: 120,
                Scope: "ReadOnly"),
            actor: "admin@corp.local");

        Assert.StartsWith("ext_sha256_", meta2.KeyPrefix);
        var validated2 = await service.ValidateKeyAsync(rawKey2);
        Assert.NotNull(validated2);
        Assert.Equal("app_byok", validated2!.AppId);
    }

    [Fact]
    public async Task BuiltInAuthHooks_SecretStorage_Presets_And_ValidationErrors_Work()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        var store = new InMemoryAuthzStore(clock);
        await store.RegisterAppAsync(new RegisterAppRequest("app_hooks", "HooksApp", "Hooks Demo", null));

        var builtInStorage = new Platform.Authz.Infrastructure.Secrets.BuiltInSecretStorageProvider(store);
        Assert.Equal("BuiltInInMemory", builtInStorage.ProviderName);

        var keyService = new AppKeyManagementService(store, builtInStorage, clock);
        var authn = new BuiltInApiKeyAuthenticator(keyService);
        var authz = new BuiltInAppKeyPolicyAuthorizer();
        Assert.Equal("AppApiKey", authn.SchemeName);

        // Validation errors on CreateKeyAsync & RegisterExternalKeyAsync
        await Assert.ThrowsAsync<KeyNotFoundException>(() => keyService.CreateKeyAsync("missing_app", new CreateAppKeyRequest("k"), "a"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => keyService.CreateKeyAsync("app_hooks", new CreateAppKeyRequest(""), "a"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => keyService.CreateKeyAsync("app_hooks", new CreateAppKeyRequest("k", LifetimeMinutes: 1), "a"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => keyService.CreateKeyAsync("app_hooks", new CreateAppKeyRequest("k", Scope: "UnknownPreset"), "a"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => keyService.RegisterExternalKeyAsync("app_hooks", new RegisterExternalAppKeyRequest("k", "short"), "a"));
        await Assert.ThrowsAsync<AuthzValidationException>(() => keyService.RegisterExternalKeyAsync("app_hooks", new RegisterExternalAppKeyRequest("k", "not-64-hex", IsPreHashed: true), "a"));

        // Presets + qualified resource:action + policies/* wildcard + validation edge cases
        foreach (var preset in new[] { "AuthorizeOnly", "ReadOnly", "PolicyPublisher", "FullAppAccess" })
        {
            var (label, p) = AppKeyPolicyEvaluator.ResolveAndValidatePolicy(preset, null);
            Assert.Equal(preset, label);
            Assert.NotEmpty(p.Statements);
        }
        Assert.Throws<AuthzValidationException>(() => AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([])));
        Assert.Throws<AuthzValidationException>(() => AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([new AppKeyPolicyStatementDto("Maybe", ["*"], ["*"])])));
        Assert.Throws<AuthzValidationException>(() => AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([new AppKeyPolicyStatementDto("Allow", [], ["*"])])));
        Assert.Throws<AuthzValidationException>(() => AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([new AppKeyPolicyStatementDto("Allow", ["*"], [])])));

        var qualifiedPolicy = AppKeyPolicyEvaluator.ValidateAndNormalize(new AppKeyPolicyDto([
            new AppKeyPolicyStatementDto("Allow", ["policies/*"], ["policies:read"])
        ]));
        Assert.True(AppKeyPolicyEvaluator.Evaluate(qualifiedPolicy, "policies/billing", "read").Allowed);
        Assert.False(AppKeyPolicyEvaluator.Evaluate(qualifiedPolicy, "policies/billing", "write").Allowed);

        // BuiltInApiKeyAuthenticator: abstain when header absent, fail on invalid key, succeed on valid key
        Assert.Null(await authn.AuthenticateAsync(new SentinelAuthnContext(new Dictionary<string, string>(), "app_hooks", "http")));
        var failed = await authn.AuthenticateAsync(new SentinelAuthnContext(new Dictionary<string, string> { ["X-Api-Key"] = "bad_key" }, "app_hooks", "http"));
        Assert.NotNull(failed);
        Assert.False(failed!.Succeeded);

        var created = await keyService.CreateKeyAsync("app_hooks", new CreateAppKeyRequest("built-in-key", 60, "ReadOnly"), "admin");
        var ok = await authn.AuthenticateAsync(new SentinelAuthnContext(new Dictionary<string, string> { ["X-Api-Key"] = created.PlainTextKey }, "app_hooks", "http"));
        Assert.NotNull(ok);
        Assert.True(ok!.Succeeded);

        // BuiltInAppKeyPolicyAuthorizer: allow read, deny write, deny cross-app, allow PlatformAdmin
        Assert.True((await authz.AuthorizeAsync(new SentinelAuthzContext(ok, "app_hooks", "policies", "read", "http"))).Allowed);
        Assert.False((await authz.AuthorizeAsync(new SentinelAuthzContext(ok, "app_hooks", "policies", "write", "http"))).Allowed);
        Assert.False((await authz.AuthorizeAsync(new SentinelAuthzContext(ok, "other_app", "policies", "read", "http"))).Allowed);
        Assert.True((await authz.AuthorizeAsync(new SentinelAuthzContext(new SentinelAuthnResult(true, IsPlatformAdmin: true), "other_app", "keys", "delete", "http"))).Allowed);

        // UpdateKeyPolicyAsync + delete primitive on BuiltInSecretStorageProvider
        var updated = await keyService.UpdateKeyPolicyAsync("app_hooks", created.Metadata.KeyId,
            new UpdateAppKeyPolicyRequest(new AppKeyPolicyDto([new AppKeyPolicyStatementDto("Allow", ["*"], ["*"])])));
        Assert.NotNull(updated);
        Assert.Equal("Custom", updated!.Scope);
        Assert.Null(await keyService.UpdateKeyPolicyAsync("app_hooks", "missing_key", new UpdateAppKeyPolicyRequest(qualifiedPolicy)));
        Assert.False(await keyService.RevokeKeyAsync("app_hooks", "missing_key"));
        Assert.True(await builtInStorage.DeleteAsync($"apps/app_hooks/api-keys/{created.Metadata.KeyId}"));
    }
}
