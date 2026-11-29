using Platform.Authz.Contracts.Dtos;

namespace Platform.Authz.Domain.Entities;

public sealed record RegisteredApp(
    string AppId,
    string Namespace,
    string DisplayName,
    string? Description,
    string EngineType,
    long ActiveVersion,
    long LatestVersion,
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
    DateTimeOffset CreatedAtUtc);

public sealed record PolicyActivationRecord(
    long ActivationId,
    string AppId,
    long FromVersion,
    long ToVersion,
    string ActionType,
    string Reason,
    string ActedBy,
    DateTimeOffset ActedAtUtc);

public sealed record StoredEntity(
    string AppId,
    string EntityType,
    string EntityId,
    IReadOnlyList<EntityRefDto> ParentRefs,
    IReadOnlyDictionary<string, object?> Attributes,
    long Revision,
    DateTimeOffset UpdatedAtUtc);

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
    DateTimeOffset UpdatedAtUtc);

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
    double DurationMs);
