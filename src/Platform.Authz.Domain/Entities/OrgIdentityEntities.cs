namespace Platform.Authz.Domain.Entities;

public sealed record SentinelOrganization(
    string OrgId,
    string DisplayName,
    bool RequireMfaForAdmins,
    string CreatedByUserId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record SentinelUser(
    string UserId,
    string OrgId,
    string Email,
    string DisplayName,
    string Role, // "Admin" | "Developer"
    string? PasswordHash,
    string Status, // "Active" | "Disabled"
    string AuthProvider, // "local" or OIDC providerId
    string? ExternalSubject,
    bool TotpEnabled,
    string? TotpSecretProtected,
    string? TotpPendingSecretProtected,
    string? TotpRecoveryHashesJson,
    long? LastTotpStep,
    int FailedLoginAttempts,
    DateTimeOffset? LockoutUntilUtc,
    bool MustChangePassword,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

public sealed record SentinelAccessPolicyRecord(
    string AccessPolicyId,
    string OrgId,
    string DisplayName,
    string? Description,
    string PolicyJson,
    bool IsSystemDefault,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record SentinelOidcProviderRecord(
    string ProviderId,
    string OrgId,
    string DisplayName,
    string ProviderType,
    string IssuerUrl,
    string ClientId,
    string? ClientSecretProtected,
    string Scopes,
    bool Enabled,
    bool AutoProvisionUsers,
    string DefaultAppIdsJson,
    string DefaultAccessPolicyIdsJson,
    string? GroupClaimName,
    string? GroupMappingsJson,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record SentinelSamlProviderRecord(
    string ProviderId,
    string OrgId,
    string DisplayName,
    string ProviderType,
    string IdpEntityId,
    string SsoUrl,
    string IdpCertificatePem,
    string? SpEntityId,
    bool Enabled,
    bool AutoProvisionUsers,
    string DefaultAppIdsJson,
    string DefaultAccessPolicyIdsJson,
    string EmailAttribute,
    string DisplayNameAttribute,
    string? GroupsAttribute,
    string? GroupMappingsJson,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);
