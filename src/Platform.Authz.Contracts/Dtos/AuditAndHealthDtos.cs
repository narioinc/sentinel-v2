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

public sealed record OtelSpanDto(
    string TraceId,
    string SpanId,
    string? ParentSpanId,
    string OperationName,
    string SourceName,
    string Kind,
    string Status,            // "Ok" | "Error" | "Unset"
    string? StatusDescription,
    DateTimeOffset StartTimeUtc,
    double DurationMs,
    IReadOnlyDictionary<string, string> Tags);

public sealed record OtelMetricsSnapshotDto(
    int TotalCapturedSpans,
    int ErrorSpanCount,
    double ErrorRatePercent,
    double P50DurationMs,
    double P95DurationMs,
    double P99DurationMs,
    double GcHeapMb,
    double WorkingSetMb,
    int Gen0Collections,
    int Gen1Collections,
    int Gen2Collections,
    int ThreadPoolThreads,
    double UptimeSeconds);

public sealed record OtelDiagnosticsResponseDto(
    bool Enabled,
    string ServiceName,
    string ServiceVersion,
    string ServerRole,
    string OtlpEndpoint,
    string? JaegerQueryUrl,
    string? JaegerError,
    string DocsPath,
    DateTimeOffset CapturedAtUtc,
    IReadOnlyDictionary<string, string> ResourceAttributes,
    OtelMetricsSnapshotDto Metrics,
    IReadOnlyList<OtelSpanDto> Spans,
    IReadOnlyList<string>? AvailableServices = null);
