using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Domain.Abstractions;

public sealed class AuthzValidationException(string message, IReadOnlyList<string>? errors = null)
    : Exception(message)
{
    public IReadOnlyList<string> Errors { get; } = errors ?? [message];
}

public sealed record CompiledBundleSummary(
    string Namespace,
    string NormalizedSchemaJson,
    IReadOnlyList<string> RegisteredEntityTypes,
    IReadOnlyList<string> RegisteredActions);

public interface IPolicyBundleCompiler
{
    CompiledBundleSummary ValidateAndSummarize(
        string expectedNamespace,
        string schemaSource,
        string policiesSource,
        IReadOnlyList<PolicyAssertionDto>? assertions = null);
}

public interface IAuthorizationEngine
{
    Task<CanResponse> CheckCanAsync(string appId, CanRequest request, CancellationToken ct = default);
    Task<CanBatchResponse> CheckCanBatchAsync(string appId, CanBatchRequest request, CancellationToken ct = default);
    Task<PermissionsResponse> GetPermissionsOnResourceAsync(string appId, PermissionsRequest request, CancellationToken ct = default);
    Task<ExplainResponse> ExplainDecisionAsync(string appId, ExplainRequest request, CancellationToken ct = default);
    Task<PlaygroundEvaluateResponse> EvaluatePlaygroundAsync(PlaygroundEvaluateRequest request, CancellationToken ct = default);
}

public interface INaturalLanguageCedarGenerator
{
    Task<GenerateCedarResponse> GenerateAsync(string appId, GenerateCedarRequest request, CancellationToken ct = default);
}

public interface IAuthzStore
{
    Task InitializeAsync(CancellationToken ct = default);

    // App Registry
    Task<RegisteredApp> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default);
    Task<RegisteredApp?> GetAppAsync(string appId, CancellationToken ct = default);
    Task<IReadOnlyList<RegisteredApp>> ListAppsAsync(CancellationToken ct = default);

    // API-Managed Immutable Versioning & Rollback
    Task<PolicyBundleVersion> PublishNextVersionAsync(
        string appId,
        string schemaSource,
        string normalizedSchemaJson,
        string policiesSource,
        string? changeNotes,
        string checksumSha256,
        IReadOnlyList<string> entityTypes,
        IReadOnlyList<string> actions,
        string actor,
        CancellationToken ct = default);

    Task<PolicyBundleVersion?> GetPolicyVersionAsync(string appId, long version, CancellationToken ct = default);
    Task<IReadOnlyList<PolicyBundleVersion>> ListPolicyVersionsAsync(string appId, CancellationToken ct = default);

    Task<PolicyActivationRecord> ActivateVersionAsync(
        string appId,
        long targetVersion,
        string reason,
        string actor,
        CancellationToken ct = default);

    Task<IReadOnlyList<PolicyActivationRecord>> ListActivationHistoryAsync(string appId, CancellationToken ct = default);

    // PIP Entities, Non-User/M2M Principals & Temporary Role Grants
    Task<long> UpsertEntitiesAsync(string appId, IReadOnlyList<EntityInputDto> entities, CancellationToken ct = default);
    Task<StoredEntity?> GetEntityAsync(string appId, string entityType, string entityId, CancellationToken ct = default);
    Task<IReadOnlyList<StoredEntity>> GetEntityWithAncestorsAsync(string appId, string entityType, string entityId, int maxDepth = 15, CancellationToken ct = default);
    Task<IReadOnlyList<StoredEntity>> ListEntitiesAsync(string appId, string? entityType = null, CancellationToken ct = default);

    Task<M2mClientRegistration> UpsertM2mClientAsync(string targetAppId, string oauthClientId, string principalType, string principalId, CancellationToken ct = default);
    Task<M2mClientRegistration?> GetM2mClientAsync(string targetAppId, string oauthClientId, CancellationToken ct = default);
    Task<IReadOnlyList<M2mClientRegistration>> ListM2mClientsAsync(string targetAppId, CancellationToken ct = default);

    Task<PrincipalRoleGrant> CreateRoleGrantAsync(PrincipalRoleGrant grant, CancellationToken ct = default);
    Task<bool> RevokeRoleGrantAsync(string appId, string grantId, CancellationToken ct = default);
    Task<IReadOnlyList<PrincipalRoleGrant>> GetPrincipalRoleGrantsAsync(string appId, string principalType, string principalId, DateTimeOffset recentExpiredCutoffUtc, CancellationToken ct = default);
    Task<IReadOnlyList<PrincipalRoleGrant>> ListAppRoleGrantsAsync(string appId, CancellationToken ct = default);
    Task<IReadOnlyList<(string AppId, string PrincipalType, string PrincipalId, string RoleId)>> ReapExpiredTemporaryRolesAsync(DateTimeOffset nowUtc, int batchSize = 250, CancellationToken ct = default);

    // Metrics & Audit
    Task AppendAuditBatchAsync(IReadOnlyList<AuditDecisionRecord> records, CancellationToken ct = default);
    Task<AppMetrics24hDto> GetAppMetrics24hAsync(string appId, DateTimeOffset sinceUtc, CancellationToken ct = default);
    Task<AuditTrailResponseDto> QueryAuditTrailAsync(
        string? appId = null,
        string? category = null,
        string? outcome = null,
        string? search = null,
        int limit = 200,
        CancellationToken ct = default);
    Task<(bool Healthy, double LatencyMs, string Detail)> PingAsync(CancellationToken ct = default);
}

public interface IPolicySyncNotifier
{
    Task PublishActiveVersionChangedAsync(string appId, long activeVersion, CancellationToken ct = default);
    Task PublishEntityInvalidatedAsync(string appId, string entityType, string entityId, CancellationToken ct = default);
}

public interface IAuditSink
{
    void Enqueue(AuditDecisionRecord record);
}
