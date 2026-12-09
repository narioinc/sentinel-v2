using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Platform.Authz.Contracts.Dtos;

namespace Sentinel.Authz.Sdk;

/// <summary>
/// Canonical Sentinel v2 SDK client supporting 1:1 parity across HTTP REST and gRPC transports.
/// Authenticate SDK-to-service calls with a scoped App API Key (<see cref="SentinelClientOptions.ApiKey"/>).
/// </summary>
public interface ISentinelClient : IDisposable
{
    IAuthzClient Authz { get; }
    IPoliciesClient Policies { get; }
    ITenantsClient Tenants { get; }
    IEntitiesClient Entities { get; }
    IRolesClient Roles { get; }
    IAuditClient Audit { get; }
    IApiKeysClient ApiKeys { get; }
    IAdminClient Admin { get; }
    IPlaygroundClient Playground { get; }
}

public interface IAuthzClient
{
    Task<CanResponse> CanAsync(CanRequest request, string? appId = null, CancellationToken ct = default);
    Task<CanBatchResponse> CanBatchAsync(CanBatchRequest request, string? appId = null, CancellationToken ct = default);
    Task<PermissionsResponse> PermissionsAsync(PermissionsRequest request, string? appId = null, CancellationToken ct = default);
    Task<ExplainResponse> ExplainAsync(ExplainRequest request, string? appId = null, CancellationToken ct = default);
}

public interface IPoliciesClient
{
    Task<IReadOnlyList<AppPolicySummaryDto>> ListAsync(string? appId = null, CancellationToken ct = default);
    Task<AppPolicySummaryDto> CreateAsync(CreateAppPolicyRequest request, string? appId = null, CancellationToken ct = default);
    Task<PublishedPolicyBundleResponse> PublishBundleAsync(PublishPolicyBundleRequest request, string policyId = "default", string? appId = null, CancellationToken ct = default);
    Task<IReadOnlyList<PolicyVersionSummaryDto>> ListVersionsAsync(string policyId = "default", string? appId = null, CancellationToken ct = default);
    Task<PolicyVersionDetailDto> GetVersionAsync(long version, string policyId = "default", string? appId = null, CancellationToken ct = default);
    Task<ActivateVersionResponse> ActivateVersionAsync(long version, ActivateVersionRequest request, string policyId = "default", string? appId = null, CancellationToken ct = default);
    Task<IReadOnlyList<ActivationHistoryDto>> ListActivationsAsync(string? policyId = null, string? appId = null, CancellationToken ct = default);
    Task<GenerateCedarResponse> GenerateAsync(GenerateCedarRequest request, string? appId = null, CancellationToken ct = default);
}

public interface ITenantsClient
{
    Task<IReadOnlyList<AppTenantSummaryDto>> ListAsync(string? appId = null, CancellationToken ct = default);
    Task<AppTenantSummaryDto> RegisterAsync(RegisterAppTenantRequest request, string? appId = null, CancellationToken ct = default);
    Task<AppTenantSummaryDto> AssignPolicyAsync(string tenantId, AssignTenantPolicyRequest request, string? appId = null, CancellationToken ct = default);
}

public interface IEntitiesClient
{
    Task<SyncEntitiesResponse> SyncAsync(SyncEntitiesRequest request, string? appId = null, CancellationToken ct = default);
    Task<IReadOnlyList<StoredEntityDto>> ListAsync(string? entityType = null, string? tenantId = null, string? appId = null, CancellationToken ct = default);
    Task<ServicePrincipalDto> RegisterServicePrincipalAsync(RegisterServicePrincipalRequest request, string? appId = null, CancellationToken ct = default);
    Task<IReadOnlyList<M2mClientSummaryDto>> ListM2mClientsAsync(string? appId = null, CancellationToken ct = default);
}

public interface IRolesClient
{
    Task<IReadOnlyList<RoleGrantDto>> ListGrantsAsync(string? tenantId = null, string? appId = null, CancellationToken ct = default);
    Task<RoleGrantDto> GrantPermanentAsync(string principalType, string principalId, GrantRoleRequest request, string? appId = null, CancellationToken ct = default);
    Task<RoleGrantDto> GrantTemporaryAsync(string principalType, string principalId, GrantTemporaryRoleRequest request, string? appId = null, CancellationToken ct = default);
    Task<bool> RevokeGrantAsync(string principalType, string principalId, string grantId, string? appId = null, CancellationToken ct = default);
}

public interface IAuditClient
{
    Task<AuditTrailResponseDto> QueryAppAsync(string? tenantId = null, string? category = null, string? outcome = null, string? search = null, int? limit = null, string? appId = null, CancellationToken ct = default);
}

public interface IApiKeysClient
{
    Task<IReadOnlyList<AppKeyMetadataDto>> ListAsync(string? appId = null, CancellationToken ct = default);
    Task<CreateAppKeyResponse> CreateAsync(CreateAppKeyRequest request, string? appId = null, CancellationToken ct = default);
    Task<AppKeyMetadataDto> RegisterExternalAsync(RegisterExternalAppKeyRequest request, string? appId = null, CancellationToken ct = default);
    Task<AppKeyMetadataDto> UpdatePolicyAsync(string keyId, UpdateAppKeyPolicyRequest request, string? appId = null, CancellationToken ct = default);
    Task<bool> RevokeAsync(string keyId, string? appId = null, CancellationToken ct = default);
}

public interface IAdminClient
{
    Task<IReadOnlyList<AppSummaryDto>> ListAppsAsync(CancellationToken ct = default);
    Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default);
    Task<AuditTrailResponseDto> QueryGlobalAuditAsync(string? appId = null, string? tenantId = null, string? category = null, string? outcome = null, string? search = null, int? limit = null, CancellationToken ct = default);
    Task<SystemHealthDashboardDto> GetSystemHealthAsync(CancellationToken ct = default);
}

public interface IPlaygroundClient
{
    Task<PlaygroundEvaluateResponse> EvaluateAsync(PlaygroundEvaluateRequest request, CancellationToken ct = default);
    Task<GenerateCedarResponse> GenerateAsync(PlaygroundGenerateRequest request, CancellationToken ct = default);
}

public sealed class SentinelClient : ISentinelClient
{
    private readonly ISentinelTransport _transport;
    private readonly string? _defaultAppId;

    public SentinelClient(SentinelClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _defaultAppId = options.DefaultAppId;
        new SentinelSdkDiagnostics(options).LogInitialized(options);
        _transport = options.Transport == SentinelTransport.Grpc
            ? new GrpcSentinelTransport(options)
            : new HttpSentinelTransport(options);

        Authz = new AuthzSubClient(this);
        Policies = new PoliciesSubClient(this);
        Tenants = new TenantsSubClient(this);
        Entities = new EntitiesSubClient(this);
        Roles = new RolesSubClient(this);
        Audit = new AuditSubClient(this);
        ApiKeys = new ApiKeysSubClient(this);
        Admin = new AdminSubClient(this);
        Playground = new PlaygroundSubClient(this);
    }

    public IAuthzClient Authz { get; }
    public IPoliciesClient Policies { get; }
    public ITenantsClient Tenants { get; }
    public IEntitiesClient Entities { get; }
    public IRolesClient Roles { get; }
    public IAuditClient Audit { get; }
    public IApiKeysClient ApiKeys { get; }
    public IAdminClient Admin { get; }
    public IPlaygroundClient Playground { get; }

    private string ResolveAppId(string? appId) =>
        !string.IsNullOrWhiteSpace(appId) ? appId :
        !string.IsNullOrWhiteSpace(_defaultAppId) ? _defaultAppId :
        throw new ArgumentException("An appId must be provided either on the call or via SentinelClientOptions.DefaultAppId.");

    public void Dispose() => _transport.Dispose();

    private sealed class AuthzSubClient(SentinelClient parent) : IAuthzClient
    {
        public Task<CanResponse> CanAsync(CanRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.CanAsync(parent.ResolveAppId(appId), request, ct);
        public Task<CanBatchResponse> CanBatchAsync(CanBatchRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.CanBatchAsync(parent.ResolveAppId(appId), request, ct);
        public Task<PermissionsResponse> PermissionsAsync(PermissionsRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.PermissionsAsync(parent.ResolveAppId(appId), request, ct);
        public Task<ExplainResponse> ExplainAsync(ExplainRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.ExplainAsync(parent.ResolveAppId(appId), request, ct);
    }

    private sealed class PoliciesSubClient(SentinelClient parent) : IPoliciesClient
    {
        public Task<IReadOnlyList<AppPolicySummaryDto>> ListAsync(string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListPoliciesAsync(parent.ResolveAppId(appId), ct);
        public Task<AppPolicySummaryDto> CreateAsync(CreateAppPolicyRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.CreatePolicyAsync(parent.ResolveAppId(appId), request, ct);
        public Task<PublishedPolicyBundleResponse> PublishBundleAsync(PublishPolicyBundleRequest request, string policyId = "default", string? appId = null, CancellationToken ct = default) =>
            parent._transport.PublishPolicyBundleAsync(parent.ResolveAppId(appId), policyId, request, ct);
        public Task<IReadOnlyList<PolicyVersionSummaryDto>> ListVersionsAsync(string policyId = "default", string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListPolicyVersionsAsync(parent.ResolveAppId(appId), policyId, ct);
        public Task<PolicyVersionDetailDto> GetVersionAsync(long version, string policyId = "default", string? appId = null, CancellationToken ct = default) =>
            parent._transport.GetPolicyVersionAsync(parent.ResolveAppId(appId), policyId, version, ct);
        public Task<ActivateVersionResponse> ActivateVersionAsync(long version, ActivateVersionRequest request, string policyId = "default", string? appId = null, CancellationToken ct = default) =>
            parent._transport.ActivatePolicyVersionAsync(parent.ResolveAppId(appId), policyId, version, request, ct);
        public Task<IReadOnlyList<ActivationHistoryDto>> ListActivationsAsync(string? policyId = null, string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListPolicyActivationsAsync(parent.ResolveAppId(appId), policyId, ct);
        public Task<GenerateCedarResponse> GenerateAsync(GenerateCedarRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.GeneratePolicyAsync(parent.ResolveAppId(appId), request, ct);
    }

    private sealed class TenantsSubClient(SentinelClient parent) : ITenantsClient
    {
        public Task<IReadOnlyList<AppTenantSummaryDto>> ListAsync(string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListTenantsAsync(parent.ResolveAppId(appId), ct);
        public Task<AppTenantSummaryDto> RegisterAsync(RegisterAppTenantRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.RegisterTenantAsync(parent.ResolveAppId(appId), request, ct);
        public Task<AppTenantSummaryDto> AssignPolicyAsync(string tenantId, AssignTenantPolicyRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.AssignTenantPolicyAsync(parent.ResolveAppId(appId), tenantId, request, ct);
    }

    private sealed class EntitiesSubClient(SentinelClient parent) : IEntitiesClient
    {
        public Task<SyncEntitiesResponse> SyncAsync(SyncEntitiesRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.SyncEntitiesAsync(parent.ResolveAppId(appId), request, ct);
        public Task<IReadOnlyList<StoredEntityDto>> ListAsync(string? entityType = null, string? tenantId = null, string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListEntitiesAsync(parent.ResolveAppId(appId), entityType, tenantId, ct);
        public Task<ServicePrincipalDto> RegisterServicePrincipalAsync(RegisterServicePrincipalRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.RegisterServicePrincipalAsync(parent.ResolveAppId(appId), request, ct);
        public Task<IReadOnlyList<M2mClientSummaryDto>> ListM2mClientsAsync(string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListM2mClientsAsync(parent.ResolveAppId(appId), ct);
    }

    private sealed class RolesSubClient(SentinelClient parent) : IRolesClient
    {
        public Task<IReadOnlyList<RoleGrantDto>> ListGrantsAsync(string? tenantId = null, string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListRoleGrantsAsync(parent.ResolveAppId(appId), tenantId, ct);
        public Task<RoleGrantDto> GrantPermanentAsync(string principalType, string principalId, GrantRoleRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.GrantPermanentRoleAsync(parent.ResolveAppId(appId), principalType, principalId, request, ct);
        public Task<RoleGrantDto> GrantTemporaryAsync(string principalType, string principalId, GrantTemporaryRoleRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.GrantTemporaryRoleAsync(parent.ResolveAppId(appId), principalType, principalId, request, ct);
        public Task<bool> RevokeGrantAsync(string principalType, string principalId, string grantId, string? appId = null, CancellationToken ct = default) =>
            parent._transport.RevokeRoleGrantAsync(parent.ResolveAppId(appId), principalType, principalId, grantId, ct);
    }

    private sealed class AuditSubClient(SentinelClient parent) : IAuditClient
    {
        public Task<AuditTrailResponseDto> QueryAppAsync(string? tenantId = null, string? category = null, string? outcome = null, string? search = null, int? limit = null, string? appId = null, CancellationToken ct = default) =>
            parent._transport.QueryAppAuditAsync(parent.ResolveAppId(appId), tenantId, category, outcome, search, limit, ct);
    }

    private sealed class ApiKeysSubClient(SentinelClient parent) : IApiKeysClient
    {
        public Task<IReadOnlyList<AppKeyMetadataDto>> ListAsync(string? appId = null, CancellationToken ct = default) =>
            parent._transport.ListApiKeysAsync(parent.ResolveAppId(appId), ct);
        public Task<CreateAppKeyResponse> CreateAsync(CreateAppKeyRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.CreateApiKeyAsync(parent.ResolveAppId(appId), request, ct);
        public Task<AppKeyMetadataDto> RegisterExternalAsync(RegisterExternalAppKeyRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.RegisterExternalApiKeyAsync(parent.ResolveAppId(appId), request, ct);
        public Task<AppKeyMetadataDto> UpdatePolicyAsync(string keyId, UpdateAppKeyPolicyRequest request, string? appId = null, CancellationToken ct = default) =>
            parent._transport.UpdateApiKeyPolicyAsync(parent.ResolveAppId(appId), keyId, request, ct);
        public Task<bool> RevokeAsync(string keyId, string? appId = null, CancellationToken ct = default) =>
            parent._transport.RevokeApiKeyAsync(parent.ResolveAppId(appId), keyId, ct);
    }

    private sealed class AdminSubClient(SentinelClient parent) : IAdminClient
    {
        public Task<IReadOnlyList<AppSummaryDto>> ListAppsAsync(CancellationToken ct = default) =>
            parent._transport.ListAppsAsync(ct);
        public Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default) =>
            parent._transport.RegisterAppAsync(request, ct);
        public Task<AuditTrailResponseDto> QueryGlobalAuditAsync(string? appId = null, string? tenantId = null, string? category = null, string? outcome = null, string? search = null, int? limit = null, CancellationToken ct = default) =>
            parent._transport.QueryGlobalAuditAsync(appId, tenantId, category, outcome, search, limit, ct);
        public Task<SystemHealthDashboardDto> GetSystemHealthAsync(CancellationToken ct = default) =>
            parent._transport.GetSystemHealthAsync(ct);
    }

    private sealed class PlaygroundSubClient(SentinelClient parent) : IPlaygroundClient
    {
        public Task<PlaygroundEvaluateResponse> EvaluateAsync(PlaygroundEvaluateRequest request, CancellationToken ct = default) =>
            parent._transport.PlaygroundEvaluateAsync(request, ct);
        public Task<GenerateCedarResponse> GenerateAsync(PlaygroundGenerateRequest request, CancellationToken ct = default) =>
            parent._transport.PlaygroundGenerateAsync(request, ct);
    }
}

public static class SentinelServiceCollectionExtensions
{
    public static IServiceCollection AddSentinelClient(
        this IServiceCollection services,
        Action<SentinelClientOptions> configure)
    {
        var options = new SentinelClientOptions();
        configure(options);
        services.AddSingleton(options);
        services.AddSingleton<ISentinelClient>(sp =>
        {
            options.Logger ??= sp.GetService<ILoggerFactory>()?.CreateLogger<SentinelClient>();
            return new SentinelClient(options);
        });
        return services;
    }
}
