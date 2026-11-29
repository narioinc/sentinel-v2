namespace Platform.Authz.Contracts.Dtos;

public sealed record PrincipalCheckInputDto(
    string Type,
    string Id,
    IReadOnlyList<string>? Roles = null,
    IReadOnlyDictionary<string, object?>? Attributes = null);

public sealed record ResourceCheckInputDto(
    string Type,
    string Id,
    IReadOnlyList<EntityRefDto>? Parents = null,
    IReadOnlyDictionary<string, object?>? Attributes = null);

public sealed record CanRequest(
    PrincipalCheckInputDto Principal,
    string Action,
    ResourceCheckInputDto Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyList<EntityInputDto>? AdditionalEntities = null,
    string? TenantId = null);

public sealed record CanResponse(
    bool Allowed,
    string Decision,
    long PolicyVersion,
    IReadOnlyList<string> DeterminingPolicies,
    IReadOnlyList<string> Errors,
    double EvaluationDurationMs,
    string PolicyId = "default",
    string? TenantId = null);

public sealed record CanBatchItemDto(
    string CorrelationId,
    string Action,
    ResourceCheckInputDto Resource);

public sealed record CanBatchRequest(
    PrincipalCheckInputDto Principal,
    IReadOnlyList<CanBatchItemDto> Items,
    IReadOnlyDictionary<string, object?>? Context = null,
    string? TenantId = null);

public sealed record CanBatchItemResultDto(
    string CorrelationId,
    bool Allowed,
    IReadOnlyList<string> DeterminingPolicies);

public sealed record CanBatchResponse(
    long PolicyVersion,
    IReadOnlyList<CanBatchItemResultDto> Results,
    double EvaluationDurationMs,
    string PolicyId = "default",
    string? TenantId = null);

public sealed record PermissionsRequest(
    PrincipalCheckInputDto Principal,
    ResourceCheckInputDto Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyList<string>? FilterActions = null,
    bool IncludeDeniedDiagnostics = true,
    string? TenantId = null);

public sealed record DeniedPermissionDiagnosticDto(
    string Reason,
    IReadOnlyList<string> DeterminingPolicies);

public sealed record PermissionsResponse(
    string Principal,
    string Resource,
    long PolicyVersion,
    IReadOnlyList<string> Permissions,
    IReadOnlyDictionary<string, DeniedPermissionDiagnosticDto>? Denied,
    double EvaluationDurationMs,
    string PolicyId = "default",
    string? TenantId = null);

public sealed record ExplainRequest(
    PrincipalCheckInputDto Principal,
    string Action,
    ResourceCheckInputDto Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyList<EntityInputDto>? AdditionalEntities = null,
    bool IncludeUnmatchedPolicies = true,
    long? TargetPolicyVersion = null,
    string? DraftPolicies = null,
    string? DraftSchema = null,
    string? TenantId = null,
    string? PolicyId = null);

public sealed record PolicyEvaluationTraceDto(
    string PolicyId,
    string Effect,
    bool Matched,
    string TraceOutcome,
    string SourceSnippet,
    IReadOnlyList<string> Errors);

public sealed record HydratedEntityViewDto(
    string Uid,
    string Source,
    IReadOnlyList<string> Parents,
    IReadOnlyDictionary<string, object?> Attributes);

public sealed record HydratedSnapshotDto(
    HydratedEntityViewDto Principal,
    HydratedEntityViewDto Resource,
    IReadOnlyDictionary<string, object?> Context,
    IReadOnlyList<string> ActiveTemporaryRoles,
    IReadOnlyList<string> RecentlyExpiredRoles);

public sealed record ExplainResponse(
    bool Allowed,
    string Decision,
    string ResolutionOutcome,
    string Summary,
    long PolicyVersion,
    bool IsDraftSimulation,
    IReadOnlyList<string> DeterminingPolicies,
    IReadOnlyList<PolicyEvaluationTraceDto> PolicyTraces,
    HydratedSnapshotDto HydratedSnapshot,
    DecisionTreeNodeDto DecisionTree,
    double EvaluationDurationMs);

public sealed record DecisionTreeNodeDto(
    string NodeId,
    string NodeType,
    string Label,
    string? Operator,
    bool EvaluatedResult,
    bool IsOnCausalPath,
    string? PolicyId = null,
    string? Effect = null,
    string? Detail = null,
    IReadOnlyDictionary<string, object?>? ResolvedValues = null,
    IReadOnlyList<DecisionTreeNodeDto>? Children = null);

public sealed record PlaygroundEvaluateRequest(
    string Namespace,
    string Policies,
    string? Schema,
    PrincipalCheckInputDto Principal,
    string Action,
    ResourceCheckInputDto Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyList<EntityInputDto>? AdditionalEntities = null);

public sealed record PlaygroundEvaluateResponse(
    bool Allowed,
    string Decision,
    string ResolutionOutcome,
    string Summary,
    IReadOnlyList<string> DeterminingPolicies,
    IReadOnlyList<string> CompilerWarningsOrErrors,
    DecisionTreeNodeDto DecisionTree,
    double EvaluationDurationMs);

public sealed record GenerateCedarRequest(
    string Description,
    bool UseExistingSchema = false,
    bool AllowSchemaExtensions = true);

public sealed record PlaygroundGenerateRequest(
    string Namespace,
    string Description);

public sealed record GenerateCedarResponse(
    string AppId,
    string Namespace,
    bool Persisted,
    bool CompilerValidated,
    string GenerationSource,
    int RepairIterationsUsed,
    string GeneratedSchema,
    string GeneratedPolicies,
    IReadOnlyList<string> Explanation,
    IReadOnlyList<PolicyAssertionDto> SuggestedTestAssertions);
