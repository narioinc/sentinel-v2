namespace Platform.Authz.Contracts.Dtos;

public sealed record AuditTrailEventDto(
    string EventId,
    DateTimeOffset TimestampUtc,
    string AppId,
    string Category,          // "PolicyChange" | "PolicyEvaluation" | "RoleGrant"
    string EventType,         // "Publish" | "Rollback" | "RollForward" | "CheckCan" | "Permissions" | "Explain" | "TemporaryRoleGrant" | "PermanentRoleGrant"
    string ActorOrPrincipal,
    string? Action,
    string? Resource,
    long? PolicyVersion,
    string Outcome,           // "Allow" | "Deny" | "Success"
    string Summary,
    IReadOnlyList<string> DeterminingPolicies,
    double? DurationMs,
    string? TenantId = null,
    string? PolicyId = null);

public sealed record AuditTrailSummaryDto(
    int TotalEvents,
    int PolicyChangeCount,
    int PolicyEvaluationCount,
    int RoleGrantCount,
    int AllowedEvaluations,
    int DeniedEvaluations,
    double AvgEvaluationDurationMs);

public sealed record AuditTrailResponseDto(
    AuditTrailSummaryDto Summary,
    IReadOnlyList<AuditTrailEventDto> Events);

public sealed record ComponentHealthDto(
    string Name,
    string Category,          // "Engine" | "Database" | "Cache" | "Messaging" | "AI" | "Pipeline"
    string Status,            // "Healthy" | "Degraded" | "Disabled" | "Unhealthy"
    double LatencyMs,
    string Summary,
    IReadOnlyDictionary<string, string> Metadata);

public sealed record SystemHealthDashboardDto(
    string OverallStatus,     // "Healthy" | "Degraded" | "Unhealthy"
    string ServerRole,
    string RuntimeVersion,
    string CedarLanguageVersion,
    DateTimeOffset CheckedAtUtc,
    double UptimeSeconds,
    double WorkingSetMb,
    int RegisteredAppsCount,
    int CompiledBundlesCount,
    IReadOnlyList<ComponentHealthDto> Components);
