namespace Platform.Authz.Enterprise;

// ============================================================================
// 1. Access Reviews & Recertification Campaigns
// ============================================================================
public sealed record CreateAccessReviewCampaignRequest(
    string Name,
    string? Description = null,
    int DueInDays = 14,
    bool IncludeApiKeys = true);

public sealed record AccessReviewDecisionRequest(
    string Decision, // "Certify" | "Revoke"
    string? Comment = null);

public sealed record AccessReviewItemDto(
    string ItemId,
    string TargetType, // "RoleGrant" | "ApiKey"
    string TargetId,
    string SubjectDisplay,
    string AccessSummary,
    string Status, // "Pending" | "Certified" | "Revoked"
    string? ReviewedBy,
    DateTimeOffset? ReviewedAtUtc,
    string? Comment);

public sealed record AccessReviewCampaignDto(
    string CampaignId,
    string AppId,
    string Name,
    string? Description,
    string Status, // "Open" | "Completed"
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset DueAtUtc,
    IReadOnlyList<AccessReviewItemDto> Items);

// ============================================================================
// 2. Policy Guardrails & Pre-Activation Test Suites
// ============================================================================
public sealed record PolicyAssertionCaseDto(
    string CaseId,
    string Name,
    string PrincipalType,
    string PrincipalId,
    IReadOnlyList<string>? Roles,
    string Action,
    string ResourceType,
    string ResourceId,
    Dictionary<string, object?>? PrincipalAttributes = null,
    Dictionary<string, object?>? ResourceAttributes = null,
    Dictionary<string, object?>? Context = null,
    bool ExpectedAllowed = true);

public sealed record UpsertPolicyTestSuiteRequest(
    string? PolicyId,
    bool BlockActivationOnFailure,
    IReadOnlyList<PolicyAssertionCaseDto> Cases);

public sealed record PolicyTestSuiteDto(
    string AppId,
    string PolicyId,
    bool BlockActivationOnFailure,
    IReadOnlyList<PolicyAssertionCaseDto> Cases,
    string UpdatedBy,
    DateTimeOffset UpdatedAtUtc);

public sealed record PolicyAssertionOutcomeDto(
    string CaseId,
    string Name,
    bool ExpectedAllowed,
    bool ActualAllowed,
    bool Passed,
    IReadOnlyList<string> DeterminingPolicies,
    string? Error = null);

public sealed record StaticAnalysisFindingDto(
    string Severity, // "High" | "Medium" | "Info"
    string Code,
    string PolicyId,
    string Message);

public sealed record PolicyTestRunResultDto(
    string AppId,
    string PolicyId,
    long Version,
    bool AllPassed,
    int PassedCount,
    int FailedCount,
    IReadOnlyList<PolicyAssertionOutcomeDto> Outcomes,
    IReadOnlyList<StaticAnalysisFindingDto> StaticFindings,
    DateTimeOffset ExecutedAtUtc);

// ============================================================================
// 3. Real-Time SIEM & Webhook Streaming
// ============================================================================
public sealed record CreateWebhookSinkRequest(
    string Name,
    string ProviderType, // "GenericWebhook" | "SplunkHec" | "Datadog" | "Slack" | "PagerDuty"
    string EndpointUrl,
    string? SigningSecret = null,
    IReadOnlyList<string>? EventTypes = null,
    bool Enabled = true);

public sealed record WebhookSinkDto(
    string SinkId,
    string AppId,
    string Name,
    string ProviderType,
    string EndpointUrl,
    bool HasSigningSecret,
    IReadOnlyList<string> EventTypes,
    bool Enabled,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc);

public sealed record WebhookDeliveryRecordDto(
    string DeliveryId,
    string SinkId,
    string EventType,
    string Status, // "Delivered" | "Simulated" | "Failed"
    int? HttpStatusCode,
    string? Error,
    string SignatureSha256,
    DateTimeOffset DeliveredAtUtc);

// ============================================================================
// 4. Blast-Radius & Least-Privilege Analytics
// ============================================================================
public sealed record PrincipalBlastRadiusDto(
    string AppId,
    string PrincipalId,
    IReadOnlyList<string> ActiveRoles,
    int PermanentGrantsCount,
    int TemporaryGrantsCount,
    int ObservedDecisionsCount,
    int ObservedAllows,
    int ObservedDenies,
    IReadOnlyList<string> ObservedActions,
    IReadOnlyList<string> ObservedResources,
    IReadOnlyList<string> UnusedRoles);

public sealed record LeastPrivilegeReportDto(
    string AppId,
    int LookbackDays,
    int TotalActiveGrants,
    int UnusedGrantsCount,
    IReadOnlyList<UnusedGrantFindingDto> UnusedGrants,
    DateTimeOffset GeneratedAtUtc);

public sealed record UnusedGrantFindingDto(
    string GrantId,
    string PrincipalType,
    string PrincipalId,
    string RoleId,
    string GrantType,
    DateTimeOffset GrantedAtUtc,
    string Recommendation);

// ============================================================================
// 5. GitOps Policy Sync & Cryptographically Signed Bundles
// ============================================================================
public sealed record UpsertGitOpsConfigRequest(
    string RepositoryUrl,
    string Branch,
    string PolicyPath,
    bool RequireSignedBundles = true,
    string? WebhookSecret = null);

public sealed record GitOpsConfigDto(
    string AppId,
    string RepositoryUrl,
    string Branch,
    string PolicyPath,
    bool RequireSignedBundles,
    bool HasWebhookSecret,
    string UpdatedBy,
    DateTimeOffset UpdatedAtUtc);

public sealed record SignBundleRequest(
    string? GitCommitSha = null,
    string? GitBranch = null,
    string? SignerKeyId = null);

public sealed record SignedBundleAttestationDto(
    string AppId,
    string PolicyId,
    long Version,
    string ChecksumSha256,
    string SignatureAlgorithm,
    string SignatureBase64,
    string SignerKeyId,
    string? GitCommitSha,
    string? GitBranch,
    string SignedBy,
    DateTimeOffset SignedAtUtc);

public sealed record BundleSignatureVerificationDto(
    string AppId,
    string PolicyId,
    long Version,
    bool IsSigned,
    bool SignatureValid,
    bool ChecksumMatchesCurrentBundle,
    string Message,
    SignedBundleAttestationDto? Attestation);

// ============================================================================
// 6. Self-Service JIT Break-Glass Elevation Workflows
// ============================================================================
public sealed record CreateBreakGlassRequest(
    string PrincipalId,
    string RoleId,
    int DurationMinutes,
    string TicketId,
    string Justification,
    string PrincipalType = "User",
    string? TenantId = null);

public sealed record ReviewBreakGlassRequest(
    string? Comment = null);

public sealed record BreakGlassRequestDto(
    string RequestId,
    string AppId,
    string PrincipalType,
    string PrincipalId,
    string RoleId,
    string? TenantId,
    int DurationMinutes,
    string TicketId,
    string Justification,
    string Status, // "Pending" | "Approved" | "Rejected"
    string RequestedBy,
    DateTimeOffset RequestedAtUtc,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAtUtc,
    string? ReviewComment,
    string? IssuedGrantId,
    DateTimeOffset? ExpiresAtUtc);

// ============================================================================
// 7. Environment Promotion Pipelines (Dev -> Staging -> Prod)
// ============================================================================
public sealed record EnvironmentStageGateDto(
    string EnvironmentName, // e.g. "dev", "staging", "prod"
    string PolicyId,
    bool RequireTestSuitePass,
    bool RequireSignedBundle,
    bool RequireZeroReplayRegressions,
    bool RequireSecondApprover);

public sealed record UpsertPromotionPipelineRequest(
    IReadOnlyList<EnvironmentStageGateDto> Stages);

public sealed record PromotionPipelineDto(
    string AppId,
    IReadOnlyList<EnvironmentStageGateDto> Stages,
    string UpdatedBy,
    DateTimeOffset UpdatedAtUtc);

public sealed record ExecutePromotionRequest(
    string FromEnvironment,
    string ToEnvironment,
    long Version,
    string? Reason = null,
    string? SecondApprover = null);

public sealed record PromotionGateCheckDto(
    string GateName,
    bool Passed,
    string Detail);

public sealed record PromotionRecordDto(
    string PromotionId,
    string AppId,
    string FromEnvironment,
    string ToEnvironment,
    string PolicyId,
    long Version,
    bool Succeeded,
    IReadOnlyList<PromotionGateCheckDto> GateChecks,
    string PromotedBy,
    string? SecondApprover,
    string? Reason,
    DateTimeOffset ExecutedAtUtc);
