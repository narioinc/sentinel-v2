namespace Platform.Authz.Contracts.Dtos;

public sealed record SyncEntitiesRequest(
    IReadOnlyList<EntityInputDto> Entities,
    string? TenantId = null);

public sealed record SyncEntitiesResponse(int UpsertedCount, long RevisionWatermark, string TenantScope = "_app");

public sealed record RegisterServicePrincipalRequest(
    string PrincipalType, // "ServicePrincipal" | "ExternalApp"
    string PrincipalId,
    string? OAuthClientId = null,
    IReadOnlyList<string>? AssignedRoles = null,
    IReadOnlyDictionary<string, object?>? Attributes = null,
    string? TenantId = null);

public sealed record ServicePrincipalDto(
    string AppId,
    string PrincipalType,
    string PrincipalId,
    string? OAuthClientId,
    IReadOnlyList<string> AssignedRoles,
    IReadOnlyDictionary<string, object?> Attributes,
    DateTimeOffset CreatedAtUtc,
    string TenantScope = "_app");

public sealed record GrantRoleRequest(
    string RoleId,
    string? Reason = null,
    string? TenantId = null);

public sealed record GrantTemporaryRoleRequest(
    string RoleId,
    int DurationMinutes,
    string Reason,
    string? TenantId = null);

public sealed record RoleGrantDto(
    string GrantId,
    string AppId,
    string PrincipalType,
    string PrincipalId,
    string RoleId,
    string GrantType, // "Permanent" | "Temporary"
    string Status,    // "Active" | "Expired" | "Revoked"
    DateTimeOffset ValidFromUtc,
    DateTimeOffset? ExpiresAtUtc,
    double? RemainingSeconds,
    string? Reason,
    string GrantedBy,
    DateTimeOffset UpdatedAtUtc,
    string TenantScope = "_app");
