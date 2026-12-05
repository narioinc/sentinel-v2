namespace Platform.Authz.Contracts.Dtos;

/// <summary>
/// A single fine-grained authorization statement attached to an App API Key.
/// Follows fail-closed IAM/Cedar semantics: explicit Deny overrides Allow; default is Deny.
/// </summary>
public sealed record AppKeyPolicyStatementDto(
    string Effect,                   // "Allow" | "Deny"
    IReadOnlyList<string> Resources, // e.g. ["authorize", "policies", "policies/billing", "tenants", "entities", "roles", "audit", "keys", "*"]
    IReadOnlyList<string> Actions);  // e.g. ["check", "explain", "read", "write", "delete", "activate", "generate", "*"]

/// <summary>
/// Fine-grained resource + action policy controlling what Sentinel service endpoints an App API Key may execute.
/// </summary>
public sealed record AppKeyPolicyDto(
    IReadOnlyList<AppKeyPolicyStatementDto> Statements);

public sealed record CreateAppKeyRequest(
    string Name,
    int LifetimeMinutes = 43200, // Default 30 days (43,200 mins); configurable by app admin
    string? Scope = null,        // Optional preset: "AuthorizeOnly" | "ReadOnly" | "PolicyPublisher" | "FullAppAccess"
    AppKeyPolicyDto? Policy = null); // Optional custom fine-grained policy (takes precedence over Scope preset)

/// <summary>
/// Registers an externally generated API key (BYOK — Bring Your Own Key) under an application.
/// Sentinel immediately hashes raw keys with SHA-256 (or accepts a pre-hashed lowercase hex SHA-256 digest
/// when <see cref="IsPreHashed"/> is true) and never persists plaintext secrets.
/// </summary>
public sealed record RegisterExternalAppKeyRequest(
    string Name,
    string ExternalKeyOrHash,
    bool IsPreHashed = false,
    string? ExternalKeyId = null,
    int LifetimeMinutes = 43200,
    string? Scope = null,
    AppKeyPolicyDto? Policy = null);

public sealed record UpdateAppKeyPolicyRequest(
    AppKeyPolicyDto Policy);

public sealed record AppKeyMetadataDto(
    string KeyId,
    string AppId,
    string Name,
    string KeyPrefix,
    string Scope,
    AppKeyPolicyDto Policy,
    string Status, // "Active" | "Expired" | "Revoked"
    string StorageProvider,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? RevokedAtUtc,
    DateTimeOffset? LastUsedAtUtc);

/// <summary>
/// Returned ONLY once immediately upon key creation. PlainTextKey is never persisted or returned again.
/// </summary>
public sealed record CreateAppKeyResponse(
    AppKeyMetadataDto Metadata,
    string PlainTextKey,
    string OneTimeNotice = "This API key will only be shown once. Store it securely now; if lost, revoke it and generate a new key.");
