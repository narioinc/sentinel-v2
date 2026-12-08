namespace Platform.Authz.Contracts.Dtos;

// ============================================================================
// 1. "What-If" Historical Audit Replay
// ============================================================================
public sealed record PolicyReplayRequest(
    int? SampleSize = 100,
    string? TenantId = null);

public sealed record PolicyReplayDiffItemDto(
    string EventId,
    DateTimeOffset TimestampUtc,
    string Principal,
    string Action,
    string Resource,
    string HistoricalOutcome,
    string CandidateOutcome,
    IReadOnlyList<string> DeterminingPolicies);

public sealed record PolicyReplayResultDto(
    string AppId,
    string PolicyId,
    long CandidateVersion,
    int TotalEvaluated,
    int UnchangedCount,
    int AllowToDenyCount,
    int DenyToAllowCount,
    int SkippedOrErrorCount,
    IReadOnlyList<PolicyReplayDiffItemDto> Diffs);

// ============================================================================
// 2. Optional 4-Eyes Policy Approval Workflow & Governance Settings
// ============================================================================
public sealed record AppGovernanceSettingsDto(
    string AppId,
    bool RequireFourEyesApproval,
    string? UpdatedBy = null,
    DateTimeOffset? UpdatedAtUtc = null);

public sealed record UpdateAppGovernanceSettingsRequest(
    bool RequireFourEyesApproval);

public sealed record CreatePolicyApprovalRequest(
    string? Reason = null,
    bool IncludeReplayImpact = true,
    int? ReplaySampleSize = 100);

public sealed record ReviewPolicyApprovalRequest(
    string? Comment = null,
    bool AutoActivate = true);

public sealed record PolicyApprovalRequestDto(
    string ApprovalId,
    string AppId,
    string PolicyId,
    long TargetVersion,
    string Status,                 // "Pending" | "Approved" | "Rejected"
    string RequestedBy,
    DateTimeOffset RequestedAtUtc,
    string? Reason,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAtUtc,
    string? ReviewComment,
    PolicyReplayResultDto? ReplayImpact,
    ActivateVersionResponse? ActivationResult = null);

// ============================================================================
// 3. Tamper-Evident Audit Hash Chain & SIEM Export
// ============================================================================
public sealed record ChainedAuditEventDto(
    string EventId,
    DateTimeOffset TimestampUtc,
    string AppId,
    string Category,
    string EventType,
    string ActorOrPrincipal,
    string? Action,
    string? Resource,
    long? PolicyVersion,
    string Outcome,
    string Summary,
    string PrevHash,
    string RecordHash,
    string? TenantId = null,
    string? PolicyId = null);

public sealed record AuditChainVerificationDto(
    string AppId,
    bool Verified,
    int TotalEventsChained,
    string ChainRootHash,
    string? PreviousCheckpointHash,
    bool CheckpointMatched,
    DateTimeOffset VerifiedAtUtc,
    string Detail);

// ============================================================================
// 4. SCIM 2.0 Provisioning (RFC 7643 / 7644)
// ============================================================================
public sealed record ScimEmailDto(string Value, string? Type = "work", bool Primary = true);

public sealed record ScimUserResourceDto(
    IReadOnlyList<string> Schemas,
    string Id,
    string UserName,
    string? DisplayName,
    bool Active,
    IReadOnlyList<ScimEmailDto>? Emails = null,
    string? Department = null);

public sealed record ScimCreateUserRequest(
    string UserName,
    string? Id = null,
    string? DisplayName = null,
    bool Active = true,
    IReadOnlyList<ScimEmailDto>? Emails = null,
    string? Department = null,
    string? TenantId = null);

public sealed record ScimGroupMemberDto(string Value, string? Display = null);

public sealed record ScimGroupResourceDto(
    IReadOnlyList<string> Schemas,
    string Id,
    string DisplayName,
    IReadOnlyList<ScimGroupMemberDto> Members);

public sealed record ScimCreateGroupRequest(
    string DisplayName,
    IReadOnlyList<ScimGroupMemberDto>? Members = null,
    string? TenantId = null);

public sealed record ScimPatchOperationDto(
    string Op,                     // "add" | "remove" | "replace"
    string? Path = null,
    IReadOnlyList<ScimGroupMemberDto>? Value = null);

public sealed record ScimPatchGroupRequest(
    IReadOnlyList<ScimPatchOperationDto> Operations,
    string? TenantId = null);

public sealed record ScimListResponseDto<T>(
    IReadOnlyList<string> Schemas,
    int TotalResults,
    int StartIndex,
    int ItemsPerPage,
    IReadOnlyList<T> Resources);
