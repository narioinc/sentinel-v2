using Platform.Authz.Contracts.Dtos;

namespace Platform.Authz.Domain.Entities;

public static class AuthzScopes
{
    public const string DefaultPolicyId = "default";
    public const string AppLevelTenantId = "_app";
    public const string DefaultMockOrgId = "org_sentinelmock";

    public static string NormalizePolicyId(string? policyId) =>
        string.IsNullOrWhiteSpace(policyId) ? DefaultPolicyId : policyId.Trim();

    public static string NormalizeTenantScope(string? tenantId) =>
        string.IsNullOrWhiteSpace(tenantId) ? AppLevelTenantId : tenantId.Trim();

    public static string NormalizeOrgId(string? orgId) =>
        string.IsNullOrWhiteSpace(orgId) ? DefaultMockOrgId : orgId.Trim();

    public static bool IsAppLevel(string? tenantId) =>
        string.IsNullOrWhiteSpace(tenantId) || tenantId.Trim().Equals(AppLevelTenantId, StringComparison.Ordinal);
}

public sealed record RegisteredApp(
    string AppId,
    string Namespace,
    string DisplayName,
    string? Description,
    string EngineType,
    long ActiveVersion,
    long LatestVersion,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    string DefaultPolicyId = AuthzScopes.DefaultPolicyId,
    string OrgId = AuthzScopes.DefaultMockOrgId);

public sealed record AppPolicy(
    string AppId,
    string PolicyId,
    string DisplayName,
    string? Description,
    long ActiveVersion,
    long LatestVersion,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record AppTenant(
    string AppId,
    string TenantId,
    string DisplayName,
    string AssignedPolicyId,
    long? PinnedVersion,
    string Status, // "Active" | "Suspended"
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record PolicyBundleVersion(
    string AppId,
    long Version,
    string SchemaSource,
    string NormalizedSchemaJson,
    string PoliciesSource,
    string? ChangeNotes,
    string ChecksumSha256,
    IReadOnlyList<string> RegisteredEntityTypes,
    IReadOnlyList<string> RegisteredActions,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    string PolicyId = AuthzScopes.DefaultPolicyId);

public sealed record PolicyActivationRecord(
    long ActivationId,
    string AppId,
    long FromVersion,
    long ToVersion,
    string ActionType,
    string Reason,
    string ActedBy,
    DateTimeOffset ActedAtUtc,
    string PolicyId = AuthzScopes.DefaultPolicyId);

public sealed record StoredEntity(
    string AppId,
    string EntityType,
    string EntityId,
    IReadOnlyList<EntityRefDto> ParentRefs,
    IReadOnlyDictionary<string, object?> Attributes,
    long Revision,
    DateTimeOffset UpdatedAtUtc,
    string TenantId = AuthzScopes.AppLevelTenantId);

public sealed record PrincipalRoleGrant(
    string GrantId,
    string AppId,
    string PrincipalType,
    string PrincipalId,
    string RoleId,
    string GrantType, // "Permanent" | "Temporary"
    string Status,    // "Active" | "Expired" | "Revoked"
    DateTimeOffset ValidFromUtc,
    DateTimeOffset? ExpiresAtUtc,
    string? Reason,
    string GrantedBy,
    DateTimeOffset UpdatedAtUtc,
    string TenantId = AuthzScopes.AppLevelTenantId);

public sealed record M2mClientRegistration(
    string TargetAppId,
    string OAuthClientId,
    string PrincipalType,
    string PrincipalId,
    bool Enabled,
    DateTimeOffset CreatedAtUtc);

public sealed record AuditDecisionRecord(
    DateTimeOffset TimestampUtc,
    string AppId,
    long PolicyVersion,
    string PrincipalUid,
    string Action,
    string ResourceUid,
    bool Allowed,
    IReadOnlyList<string> DeterminingPolicies,
    double DurationMs,
    string? TenantId = null,
    string PolicyId = AuthzScopes.DefaultPolicyId);
