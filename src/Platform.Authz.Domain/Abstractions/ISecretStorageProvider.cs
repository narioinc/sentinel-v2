namespace Platform.Authz.Domain.Abstractions;

/// <summary>
/// Envelope persisted by any <see cref="ISecretStorageProvider"/> implementation.
/// Only the cryptographic hash (never the plaintext secret) is stored by Sentinel.
/// </summary>
public sealed record SecretEnvelope(
    string KeyPath,
    string SecretHash,
    IReadOnlyDictionary<string, string> Metadata,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    bool Revoked = false,
    DateTimeOffset? RevokedAtUtc = null,
    DateTimeOffset? LastUsedAtUtc = null);

/// <summary>
/// Pluggable secret storage primitive interface.
/// Implement <see cref="ReadAsync"/>, <see cref="WriteAsync"/>, <see cref="DeleteAsync"/>,
/// and <see cref="ListAsync"/> to integrate Sentinel App API Keys with any external secret
/// store (e.g., HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, or HSM).
/// </summary>
public interface ISecretStorageProvider
{
    /// <summary>Display name of the active storage backend (e.g. "BuiltInPostgres", "HashiCorpVault").</summary>
    string ProviderName { get; }

    /// <summary>Writes or updates a secret envelope at the given logical key path.</summary>
    Task WriteAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default);

    /// <summary>Reads a secret envelope by its logical key path, or null if not found.</summary>
    Task<SecretEnvelope?> ReadAsync(string keyPath, CancellationToken ct = default);

    /// <summary>Deletes or tombstones a secret envelope at the given logical key path.</summary>
    Task<bool> DeleteAsync(string keyPath, CancellationToken ct = default);

    /// <summary>Lists all secret envelopes whose key path starts with <paramref name="keyPathPrefix"/>.</summary>
    Task<IReadOnlyList<SecretEnvelope>> ListAsync(string keyPathPrefix, CancellationToken ct = default);
}
