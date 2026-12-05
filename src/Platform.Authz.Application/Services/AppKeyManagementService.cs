using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Application.Services;

public sealed record ValidatedAppApiKey(
    string AppId,
    string KeyId,
    string Name,
    string Scope,
    AppKeyPolicyDto Policy);

/// <summary>
/// Manages per-application API Keys with configurable lifetimes, show-once plaintext generation,
/// fine-grained resource/action authorization policies, and constant-time SHA-256 verification.
/// Persists exclusively through the pluggable <see cref="ISecretStorageProvider"/> primitives (Read/Write/Delete/List).
/// </summary>
public sealed class AppKeyManagementService(
    IAuthzStore appStore,
    ISecretStorageProvider secretStorage,
    TimeProvider timeProvider)
{
    private const string KeyPrefixToken = "snt_live_";
    private const int MinLifetimeMinutes = 5;
    private const int MaxLifetimeMinutes = 365 * 24 * 60; // Up to 1 year

    private static readonly JsonSerializerOptions PolicyJsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<CreateAppKeyResponse> CreateKeyAsync(
        string appId,
        CreateAppKeyRequest request,
        string actor,
        CancellationToken ct = default)
    {
        _ = await appStore.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        if (string.IsNullOrWhiteSpace(request.Name))
            throw new AuthzValidationException("A descriptive key 'name' is required.");

        if (request.LifetimeMinutes is < MinLifetimeMinutes or > MaxLifetimeMinutes)
            throw new AuthzValidationException(
                $"Key 'lifetimeMinutes' must be between {MinLifetimeMinutes} minutes and {MaxLifetimeMinutes} minutes (365 days).");

        var (scopeLabel, policy) = AppKeyPolicyEvaluator.ResolveAndValidatePolicy(request.Scope, request.Policy);
        var policyJson = JsonSerializer.Serialize(policy, PolicyJsonOptions);

        var now = timeProvider.GetUtcNow();
        var expiresAt = now.AddMinutes(request.LifetimeMinutes);
        var keyId = $"k_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}";
        var secretRandom = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var encodedApp = Base64UrlEncode(Encoding.UTF8.GetBytes(appId));

        // Format: snt_live_<base64url(appId)>.<keyId>.<random32bytes>
        // Allows O(1) ReadAsync(keyPath) lookup in ANY pluggable ISecretStorageProvider without secondary indexes.
        var plainTextKey = $"{KeyPrefixToken}{encodedApp}.{keyId}.{secretRandom}";
        var keyPrefix = $"{KeyPrefixToken}{keyId}...";
        var secretHash = ComputeSha256Hex(plainTextKey);
        var keyPath = BuildKeyPath(appId, keyId);

        var metadata = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["appId"] = appId,
            ["keyId"] = keyId,
            ["name"] = request.Name.Trim(),
            ["keyPrefix"] = keyPrefix,
            ["scope"] = scopeLabel,
            ["policyJson"] = policyJson,
            ["createdBy"] = actor
        };

        var envelope = new SecretEnvelope(
            KeyPath: keyPath,
            SecretHash: secretHash,
            Metadata: metadata,
            CreatedAtUtc: now,
            ExpiresAtUtc: expiresAt,
            Revoked: false,
            RevokedAtUtc: null,
            LastUsedAtUtc: null);

        await secretStorage.WriteAsync(keyPath, envelope, ct);

        return new CreateAppKeyResponse(
            Metadata: ToDto(envelope, now, secretStorage.ProviderName),
            PlainTextKey: plainTextKey);
    }

    /// <summary>
    /// Registers an externally generated API key (BYOK). Stores only the SHA-256 hash and a secondary
    /// hash-pointer envelope at <c>apps/_by-hash/{sha256}</c> so ANY pluggable <see cref="ISecretStorageProvider"/>
    /// can validate arbitrary external key formats in O(1) time without extra database indexes.
    /// </summary>
    public async Task<AppKeyMetadataDto> RegisterExternalKeyAsync(
        string appId,
        RegisterExternalAppKeyRequest request,
        string actor,
        CancellationToken ct = default)
    {
        _ = await appStore.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        if (string.IsNullOrWhiteSpace(request.Name))
            throw new AuthzValidationException("A descriptive key 'name' is required.");

        if (string.IsNullOrWhiteSpace(request.ExternalKeyOrHash))
            throw new AuthzValidationException("'externalKeyOrHash' is required.");

        if (request.LifetimeMinutes is < MinLifetimeMinutes or > MaxLifetimeMinutes)
            throw new AuthzValidationException(
                $"Key 'lifetimeMinutes' must be between {MinLifetimeMinutes} minutes and {MaxLifetimeMinutes} minutes (365 days).");

        var rawInput = request.ExternalKeyOrHash.Trim();
        string secretHash;
        string keyPrefix;

        if (request.IsPreHashed)
        {
            if (rawInput.Length != 64 || !rawInput.All(Uri.IsHexDigit))
                throw new AuthzValidationException("When 'isPreHashed' is true, 'externalKeyOrHash' must be a 64-character SHA-256 hex digest.");
            secretHash = rawInput.ToLowerInvariant();
            keyPrefix = $"ext_sha256_{secretHash[..8]}...";
        }
        else
        {
            if (rawInput.Length < 16)
                throw new AuthzValidationException("External API keys must be at least 16 characters long.");
            secretHash = ComputeSha256Hex(rawInput);
            keyPrefix = $"ext_{rawInput[..Math.Min(8, rawInput.Length)]}...";
        }

        var (scopeLabel, policy) = AppKeyPolicyEvaluator.ResolveAndValidatePolicy(request.Scope, request.Policy);
        var policyJson = JsonSerializer.Serialize(policy, PolicyJsonOptions);

        var now = timeProvider.GetUtcNow();
        var expiresAt = now.AddMinutes(request.LifetimeMinutes);
        var keyId = !string.IsNullOrWhiteSpace(request.ExternalKeyId)
            ? request.ExternalKeyId.Trim()
            : $"ext_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}";
        var keyPath = BuildKeyPath(appId, keyId);

        var metadata = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["appId"] = appId,
            ["keyId"] = keyId,
            ["name"] = request.Name.Trim(),
            ["keyPrefix"] = keyPrefix,
            ["scope"] = scopeLabel,
            ["policyJson"] = policyJson,
            ["createdBy"] = actor,
            ["keyOrigin"] = "External"
        };

        var envelope = new SecretEnvelope(
            KeyPath: keyPath,
            SecretHash: secretHash,
            Metadata: metadata,
            CreatedAtUtc: now,
            ExpiresAtUtc: expiresAt,
            Revoked: false,
            RevokedAtUtc: null,
            LastUsedAtUtc: null);

        await secretStorage.WriteAsync(keyPath, envelope, ct);

        // Secondary O(1) hash pointer so arbitrary external key formats resolve directly via ReadAsync
        var hashPointerPath = BuildExternalHashPath(secretHash);
        var pointerEnvelope = new SecretEnvelope(
            KeyPath: hashPointerPath,
            SecretHash: secretHash,
            Metadata: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["targetKeyPath"] = keyPath,
                ["appId"] = appId,
                ["keyId"] = keyId
            },
            CreatedAtUtc: now,
            ExpiresAtUtc: expiresAt,
            Revoked: false,
            RevokedAtUtc: null,
            LastUsedAtUtc: null);
        await secretStorage.WriteAsync(hashPointerPath, pointerEnvelope, ct);

        return ToDto(envelope, now, secretStorage.ProviderName);
    }

    public async Task<IReadOnlyList<AppKeyMetadataDto>> ListKeysAsync(string appId, CancellationToken ct = default)
    {
        _ = await appStore.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var now = timeProvider.GetUtcNow();
        var envelopes = await secretStorage.ListAsync(BuildAppPrefix(appId), ct);
        return envelopes
            .OrderByDescending(e => e.CreatedAtUtc)
            .Select(e => ToDto(e, now, secretStorage.ProviderName))
            .ToList();
    }

    public async Task<AppKeyMetadataDto?> UpdateKeyPolicyAsync(
        string appId,
        string keyId,
        UpdateAppKeyPolicyRequest request,
        CancellationToken ct = default)
    {
        var keyPath = BuildKeyPath(appId, keyId);
        var existing = await secretStorage.ReadAsync(keyPath, ct);
        if (existing is null)
            return null;

        var normalized = AppKeyPolicyEvaluator.ValidateAndNormalize(request.Policy);
        var updatedMeta = new Dictionary<string, string>(existing.Metadata, StringComparer.Ordinal)
        {
            ["scope"] = "Custom",
            ["policyJson"] = JsonSerializer.Serialize(normalized, PolicyJsonOptions)
        };

        var updated = existing with { Metadata = updatedMeta };
        await secretStorage.WriteAsync(keyPath, updated, ct);

        return ToDto(updated, timeProvider.GetUtcNow(), secretStorage.ProviderName);
    }

    public async Task<bool> RevokeKeyAsync(string appId, string keyId, CancellationToken ct = default)
    {
        var keyPath = BuildKeyPath(appId, keyId);
        var existing = await secretStorage.ReadAsync(keyPath, ct);
        if (existing is null)
            return false;

        if (!existing.Revoked)
        {
            var now = timeProvider.GetUtcNow();
            await secretStorage.WriteAsync(
                keyPath,
                existing with { Revoked = true, RevokedAtUtc = now },
                ct);

            // Clean up BYOK hash pointer if this was an externally registered key
            if (existing.Metadata.TryGetValue("keyOrigin", out var origin) &&
                string.Equals(origin, "External", StringComparison.OrdinalIgnoreCase))
            {
                await secretStorage.DeleteAsync(BuildExternalHashPath(existing.SecretHash), ct);
            }
        }

        return true;
    }

    public async Task<ValidatedAppApiKey?> ValidateKeyAsync(string plainTextKey, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(plainTextKey))
            return null;

        string? keyPath = null;
        string? appId = null;
        string? keyId = null;
        var candidateHash = ComputeSha256Hex(plainTextKey);

        if (plainTextKey.StartsWith(KeyPrefixToken, StringComparison.Ordinal))
        {
            var body = plainTextKey[KeyPrefixToken.Length..];
            var parts = body.Split('.');
            if (parts.Length != 3)
                return null;

            try
            {
                appId = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
            }
            catch
            {
                return null;
            }

            keyId = parts[1];
            if (string.IsNullOrWhiteSpace(appId) || string.IsNullOrWhiteSpace(keyId))
                return null;

            keyPath = BuildKeyPath(appId, keyId);
        }
        else
        {
            // BYOK external key lookup via O(1) hash pointer
            var pointer = await secretStorage.ReadAsync(BuildExternalHashPath(candidateHash), ct);
            if (pointer is null || pointer.Revoked)
                return null;
            if (!pointer.Metadata.TryGetValue("targetKeyPath", out keyPath) ||
                !pointer.Metadata.TryGetValue("appId", out appId) ||
                !pointer.Metadata.TryGetValue("keyId", out keyId))
                return null;
        }

        var envelope = await secretStorage.ReadAsync(keyPath, ct);
        if (envelope is null || envelope.Revoked)
            return null;

        var now = timeProvider.GetUtcNow();
        if (envelope.ExpiresAtUtc <= now)
            return null;

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(candidateHash),
                Encoding.ASCII.GetBytes(envelope.SecretHash)))
            return null;

        // Best-effort update of lastUsedAtUtc (throttled to avoid write amplification on hot path)
        if (envelope.LastUsedAtUtc is null || (now - envelope.LastUsedAtUtc.Value) > TimeSpan.FromMinutes(1))
        {
            try
            {
                await secretStorage.WriteAsync(keyPath, envelope with { LastUsedAtUtc = now }, ct);
            }
            catch
            {
                // Never fail auth if an external read-only/rate-limited secret store rejects a timestamp update
            }
        }

        var name = envelope.Metadata.TryGetValue("name", out var n) ? n : keyId;
        var scope = envelope.Metadata.TryGetValue("scope", out var s) ? s : "FullAppAccess";
        var policy = DeserializePolicy(envelope.Metadata, scope);
        return new ValidatedAppApiKey(appId, keyId, name, scope, policy);
    }

    private static AppKeyPolicyDto DeserializePolicy(IReadOnlyDictionary<string, string> metadata, string fallbackScope)
    {
        if (metadata.TryGetValue("policyJson", out var json) && !string.IsNullOrWhiteSpace(json))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<AppKeyPolicyDto>(json, PolicyJsonOptions);
                if (parsed is { Statements.Count: > 0 })
                    return parsed;
            }
            catch
            {
                // Fall back to fail-closed empty policy if corrupted
                return new AppKeyPolicyDto([]);
            }
        }

        // Legacy envelope without policyJson: resolve from scope label
        return AppKeyPolicyEvaluator.ResolveAndValidatePolicy(fallbackScope, null).Policy;
    }

    private static string BuildAppPrefix(string appId) => $"apps/{appId}/api-keys/";
    private static string BuildKeyPath(string appId, string keyId) => $"apps/{appId}/api-keys/{keyId}";
    private static string BuildExternalHashPath(string secretHash) => $"apps/_by-hash/{secretHash}";

    private static string ComputeSha256Hex(string input) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(input)));

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            _ => padded
        };
        return Convert.FromBase64String(padded);
    }

    private static AppKeyMetadataDto ToDto(SecretEnvelope e, DateTimeOffset now, string providerName)
    {
        var status = e.Revoked
            ? "Revoked"
            : e.ExpiresAtUtc <= now
                ? "Expired"
                : "Active";

        var scope = e.Metadata.GetValueOrDefault("scope", "FullAppAccess");

        return new AppKeyMetadataDto(
            KeyId: e.Metadata.GetValueOrDefault("keyId", e.KeyPath.Split('/').Last()),
            AppId: e.Metadata.GetValueOrDefault("appId", ""),
            Name: e.Metadata.GetValueOrDefault("name", ""),
            KeyPrefix: e.Metadata.GetValueOrDefault("keyPrefix", ""),
            Scope: scope,
            Policy: DeserializePolicy(e.Metadata, scope),
            Status: status,
            StorageProvider: providerName,
            CreatedBy: e.Metadata.GetValueOrDefault("createdBy", "app-admin"),
            CreatedAtUtc: e.CreatedAtUtc,
            ExpiresAtUtc: e.ExpiresAtUtc,
            RevokedAtUtc: e.RevokedAtUtc,
            LastUsedAtUtc: e.LastUsedAtUtc);
    }
}
