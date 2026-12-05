using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Infrastructure.Secrets;

/// <summary>
/// Default built-in <see cref="ISecretStorageProvider"/> backed by Sentinel's own application
/// storage layer (<see cref="IAuthzStore"/>: PostgreSQL <c>app_secret_envelopes</c> or In-Memory).
/// Developers can replace this with any external secret store (Vault, AWS Secrets Manager,
/// Azure Key Vault, GCP Secret Manager) by implementing <see cref="ISecretStorageProvider"/>
/// and registering it via <c>services.AddSentinelSecretStorage&lt;MyVaultSecretProvider&gt;()</c>.
/// </summary>
public sealed class BuiltInSecretStorageProvider(IAuthzStore store) : ISecretStorageProvider
{
    public string ProviderName => store.GetType().Name.Contains("Postgres", StringComparison.OrdinalIgnoreCase)
        ? "BuiltInPostgres"
        : "BuiltInInMemory";

    public Task WriteAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default) =>
        store.WriteSecretAsync(keyPath, envelope, ct);

    public Task<SecretEnvelope?> ReadAsync(string keyPath, CancellationToken ct = default) =>
        store.ReadSecretAsync(keyPath, ct);

    public Task<bool> DeleteAsync(string keyPath, CancellationToken ct = default) =>
        store.DeleteSecretAsync(keyPath, ct);

    public Task<IReadOnlyList<SecretEnvelope>> ListAsync(string keyPathPrefix, CancellationToken ct = default) =>
        store.ListSecretsAsync(keyPathPrefix, ct);
}
