namespace Platform.Authz.Contracts.Dtos;

public sealed record EntityRefDto(string Type, string Id);

public sealed record EntityInputDto(
    string Type,
    string Id,
    IReadOnlyList<EntityRefDto>? Parents = null,
    IReadOnlyDictionary<string, object?>? Attributes = null);

public sealed record RegisterAppRequest(
    string AppId,
    string Namespace,
    string DisplayName,
    string? Description = null);

public sealed record AppMetrics24hDto(
    long TotalChecks,
    long AllowedCount,
    long DeniedCount);

public sealed record AppSummaryDto(
    string AppId,
    string Namespace,
    string DisplayName,
    string? Description,
    string EngineType,
    long ActiveVersion,
    long LatestVersion,
    int TotalVersions,
    bool IsRolledBack,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    AppMetrics24hDto Metrics24h);

public sealed record PolicyAssertionDto(
    string Description,
    EntityInputDto Principal,
    string Action,
    EntityInputDto Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    bool ExpectedAllowed = true);

/// <summary>
/// Note: No version field exists here — versioning is 100% API-managed (latest_version + 1).
/// </summary>
public sealed record PublishPolicyBundleRequest(
    string Schema,
    string Policies,
    string? ChangeNotes = null,
    string ValidationMode = "Strict",
    IReadOnlyList<PolicyAssertionDto>? Assertions = null);

public sealed record PublishedPolicyBundleResponse(
    string AppId,
    long AssignedVersion,
    long ActiveVersion,
    long LatestVersion,
    string Namespace,
    string ChecksumSha256,
    IReadOnlyList<string> RegisteredEntityTypes,
    IReadOnlyList<string> RegisteredActions,
    int AssertionsPassed,
    DateTimeOffset CreatedAtUtc);

public sealed record PolicyVersionSummaryDto(
    long Version,
    bool IsActive,
    bool IsLatest,
    string? ChangeNotes,
    string ChecksumSha256,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc);

public sealed record PolicyVersionDetailDto(
    string AppId,
    string Namespace,
    long Version,
    bool IsActive,
    bool IsLatest,
    string Schema,
    string Policies,
    string? ChangeNotes,
    string ChecksumSha256,
    IReadOnlyList<string> RegisteredEntityTypes,
    IReadOnlyList<string> RegisteredActions,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc);

public sealed record ActivateVersionRequest(string Reason);

public sealed record ActivateVersionResponse(
    string AppId,
    long PreviousActiveVersion,
    long ActiveVersion,
    long LatestVersion,
    string ActionType,
    string ActivatedBy,
    string Reason,
    DateTimeOffset ActivatedAtUtc);

public sealed record ActivationHistoryDto(
    long ActivationId,
    string AppId,
    long FromVersion,
    long ToVersion,
    string ActionType,
    string Reason,
    string ActedBy,
    DateTimeOffset ActedAtUtc,
    string PolicyId = "default");

public sealed record CreateAppPolicyRequest(
    string PolicyId,
    string DisplayName,
    string? Description = null);

public sealed record AppPolicySummaryDto(
    string AppId,
    string PolicyId,
    string DisplayName,
    string? Description,
    long ActiveVersion,
    long LatestVersion,
    int TotalVersions,
    bool IsDefault,
    bool IsRolledBack,
    int AssignedTenantCount,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record RegisterAppTenantRequest(
    string TenantId,
    string DisplayName,
    string AssignedPolicyId = "default",
    long? PinnedVersion = null);

public sealed record AssignTenantPolicyRequest(
    string AssignedPolicyId,
    long? PinnedVersion = null,
    string? Status = null);

public sealed record AppTenantSummaryDto(
    string AppId,
    string TenantId,
    string DisplayName,
    string AssignedPolicyId,
    long? PinnedVersion,
    long EffectivePolicyVersion,
    string Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);
