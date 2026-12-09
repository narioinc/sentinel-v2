using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;

namespace Sentinel.Authz.Sdk;

internal sealed class GrpcSentinelTransport : ISentinelTransport
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly GrpcChannel _channel;
    private readonly SentinelClientOptions _options;
    private readonly SentinelSdkDiagnostics _diag;
    private readonly AuthzDataPlane.AuthzDataPlaneClient _dataPlane;
    private readonly AuthzControlPlane.AuthzControlPlaneClient _controlPlane;
    private readonly AuthzAdmin.AuthzAdminClient _admin;
    private readonly AuthzPlayground.AuthzPlaygroundClient _playground;

    public GrpcSentinelTransport(SentinelClientOptions options)
    {
        _options = options;
        _diag = new SentinelSdkDiagnostics(options);
        var address = string.IsNullOrWhiteSpace(options.GrpcEndpoint) ? options.Endpoint : options.GrpcEndpoint;
        var channelOpts = new GrpcChannelOptions();
        if (options.HttpMessageHandler is not null)
        {
            channelOpts.HttpHandler = options.HttpMessageHandler;
            channelOpts.DisposeHttpClient = false;
        }
        _channel = GrpcChannel.ForAddress(address, channelOpts);
        _dataPlane = new AuthzDataPlane.AuthzDataPlaneClient(_channel);
        _controlPlane = new AuthzControlPlane.AuthzControlPlaneClient(_channel);
        _admin = new AuthzAdmin.AuthzAdminClient(_channel);
        _playground = new AuthzPlayground.AuthzPlaygroundClient(_channel);
    }

    private async Task<Metadata> BuildMetadataAsync(CancellationToken ct)
    {
        var meta = new Metadata();
        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
            meta.Add("x-api-key", _options.ApiKey);
        if (_options.BearerTokenProvider is not null)
        {
            var token = await _options.BearerTokenProvider(ct);
            if (!string.IsNullOrWhiteSpace(token))
                meta.Add("authorization", $"Bearer {token}");
        }
        if (!string.IsNullOrWhiteSpace(_options.PlatformAdminKey))
            meta.Add("x-platform-admin-key", _options.PlatformAdminKey);
        if (!string.IsNullOrWhiteSpace(_options.OAuthClientId))
            meta.Add("x-oauth-client-id", _options.OAuthClientId);
        if (_options.AuthHeadersProvider is not null)
        {
            var custom = await _options.AuthHeadersProvider(new SentinelRequestContext("GRPC", "platform.authz.v1", null, SentinelTransport.Grpc), ct);
            foreach (var kv in custom)
                meta.Add(kv.Key.ToLowerInvariant(), kv.Value);
        }
        return meta;
    }

    private async Task<T> ExecAsync<T>(
        Func<CallOptions, Task<T>> call,
        CancellationToken ct,
        [CallerMemberName] string operation = "grpc")
    {
        using var activity = _diag.StartSpan(operation, "platform.authz.v1");
        var sw = Stopwatch.StartNew();
        try
        {
            var meta = await BuildMetadataAsync(ct);
            var tp = SentinelSdkDiagnostics.CurrentTraceparent(activity);
            if (!string.IsNullOrWhiteSpace(tp) && meta.Get("traceparent") is null)
                meta.Add("traceparent", tp);
            _diag.LogTraceStart(operation, "platform.authz.v1", tp);

            var opts = new CallOptions(meta, DateTime.UtcNow.Add(_options.Timeout), ct);
            var res = await call(opts);
            _diag.LogSuccess(operation, "platform.authz.v1", sw.Elapsed.TotalMilliseconds, activity);
            return res;
        }
        catch (RpcException ex)
        {
            var mapped = SentinelErrorMapper.FromGrpc(ex);
            _diag.LogFailure(operation, "platform.authz.v1", sw.Elapsed.TotalMilliseconds, mapped, mapped.StatusCode, activity);
            throw mapped;
        }
        catch (Exception ex)
        {
            _diag.LogFailure(operation, "platform.authz.v1", sw.Elapsed.TotalMilliseconds, ex, null, activity);
            throw;
        }
    }

    private static string Serialize(object obj) => JsonSerializer.Serialize(obj, JsonOpts);
    private static T Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, JsonOpts)!;

    private static PrincipalInput ToProtoPrincipal(PrincipalCheckInputDto p)
    {
        var proto = new PrincipalInput
        {
            Type = p.Type,
            Id = p.Id,
            AttributesJson = p.Attributes is not null ? Serialize(p.Attributes) : ""
        };
        if (p.Roles is not null) proto.Roles.AddRange(p.Roles);
        return proto;
    }

    private static ResourceInput ToProtoResource(ResourceCheckInputDto r)
    {
        var proto = new ResourceInput
        {
            Type = r.Type,
            Id = r.Id,
            AttributesJson = r.Attributes is not null ? Serialize(r.Attributes) : ""
        };
        if (r.Parents is not null)
            proto.Parents.AddRange(r.Parents.Select(x => new GrpcEntityRef { Type = x.Type, Id = x.Id }));
        return proto;
    }

    // --- Data Plane ---
    public async Task<CanResponse> CanAsync(string appId, CanRequest req, CancellationToken ct)
    {
        var rpcReq = new DataPlaneCanRequest
        {
            AppId = appId,
            Principal = ToProtoPrincipal(req.Principal),
            Action = req.Action,
            Resource = ToProtoResource(req.Resource),
            ContextJson = req.Context is not null ? Serialize(req.Context) : "",
            AdditionalEntitiesJson = req.AdditionalEntities is not null ? Serialize(req.AdditionalEntities) : "",
            TenantId = req.TenantId ?? ""
        };
        var res = await ExecAsync(opts => _dataPlane.CheckCanAsync(rpcReq, opts).ResponseAsync, ct);
        return new CanResponse(res.Allowed, res.Decision, res.PolicyVersion, res.DeterminingPolicies.ToList(), res.Errors.ToList(), res.EvaluationDurationMs, res.PolicyId, req.TenantId);
    }

    public async Task<CanBatchResponse> CanBatchAsync(string appId, CanBatchRequest req, CancellationToken ct)
    {
        var rpcReq = new DataPlaneCanBatchRequest
        {
            AppId = appId,
            Principal = ToProtoPrincipal(req.Principal),
            ContextJson = req.Context is not null ? Serialize(req.Context) : "",
            TenantId = req.TenantId ?? ""
        };
        rpcReq.Items.AddRange(req.Items.Select(i => new DataPlaneCanBatchItem
        {
            CorrelationId = i.CorrelationId,
            Action = i.Action,
            Resource = ToProtoResource(i.Resource)
        }));
        var res = await ExecAsync(opts => _dataPlane.CheckCanBatchAsync(rpcReq, opts).ResponseAsync, ct);
        return new CanBatchResponse(
            res.PolicyVersion,
            res.Results.Select(r => new CanBatchItemResultDto(r.CorrelationId, r.Allowed, r.DeterminingPolicies.ToList())).ToList(),
            res.EvaluationDurationMs,
            res.PolicyId,
            req.TenantId);
    }

    public async Task<PermissionsResponse> PermissionsAsync(string appId, PermissionsRequest req, CancellationToken ct)
    {
        var rpcReq = new DataPlanePermissionsRequest
        {
            AppId = appId,
            Principal = ToProtoPrincipal(req.Principal),
            Resource = ToProtoResource(req.Resource),
            ContextJson = req.Context is not null ? Serialize(req.Context) : "",
            TenantId = req.TenantId ?? ""
        };
        if (req.FilterActions is not null) rpcReq.CandidateActions.AddRange(req.FilterActions);
        var res = await ExecAsync(opts => _dataPlane.GetPermissionsAsync(rpcReq, opts).ResponseAsync, ct);
        var deniedMap = res.DeniedActions.ToDictionary(a => a, _ => new DeniedPermissionDiagnosticDto("Denied by policy", []));
        return new PermissionsResponse(
            $"{req.Principal.Type}::\"{req.Principal.Id}\"",
            $"{req.Resource.Type}::\"{req.Resource.Id}\"",
            res.PolicyVersion,
            res.AllowedActions.ToList(),
            deniedMap,
            res.EvaluationDurationMs,
            res.PolicyId,
            req.TenantId);
    }

    public async Task<ExplainResponse> ExplainAsync(string appId, ExplainRequest req, CancellationToken ct)
    {
        var rpcReq = new DataPlaneExplainRequest
        {
            AppId = appId,
            Principal = ToProtoPrincipal(req.Principal),
            Action = req.Action,
            Resource = ToProtoResource(req.Resource),
            ContextJson = req.Context is not null ? Serialize(req.Context) : "",
            AdditionalEntitiesJson = req.AdditionalEntities is not null ? Serialize(req.AdditionalEntities) : "",
            TenantId = req.TenantId ?? ""
        };
        var res = await ExecAsync(opts => _dataPlane.ExplainDecisionAsync(rpcReq, opts).ResponseAsync, ct);
        return Deserialize<ExplainResponse>(res.ExplainJson);
    }

    // --- Playground ---
    public async Task<PlaygroundEvaluateResponse> PlaygroundEvaluateAsync(PlaygroundEvaluateRequest req, CancellationToken ct) =>
        Deserialize<PlaygroundEvaluateResponse>((await ExecAsync(opts => _playground.EvaluateAsync(new JsonRpcRequest { PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<GenerateCedarResponse> PlaygroundGenerateAsync(PlaygroundGenerateRequest req, CancellationToken ct) =>
        Deserialize<GenerateCedarResponse>((await ExecAsync(opts => _playground.GenerateAsync(new JsonRpcRequest { PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    // --- Policies ---
    public async Task<IReadOnlyList<AppPolicySummaryDto>> ListPoliciesAsync(string appId, CancellationToken ct) =>
        Deserialize<List<AppPolicySummaryDto>>((await ExecAsync(opts => _controlPlane.ListPoliciesAsync(new AppScopedRequest { AppId = appId }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppPolicySummaryDto> CreatePolicyAsync(string appId, CreateAppPolicyRequest req, CancellationToken ct) =>
        Deserialize<AppPolicySummaryDto>((await ExecAsync(opts => _controlPlane.CreatePolicyAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<PublishedPolicyBundleResponse> PublishPolicyBundleAsync(string appId, string policyId, PublishPolicyBundleRequest req, CancellationToken ct) =>
        Deserialize<PublishedPolicyBundleResponse>((await ExecAsync(opts => _controlPlane.PublishPolicyBundleAsync(new PolicyScopedJsonRequest { AppId = appId, PolicyId = policyId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<IReadOnlyList<PolicyVersionSummaryDto>> ListPolicyVersionsAsync(string appId, string policyId, CancellationToken ct) =>
        Deserialize<List<PolicyVersionSummaryDto>>((await ExecAsync(opts => _controlPlane.ListPolicyVersionsAsync(new PolicyScopedRequest { AppId = appId, PolicyId = policyId }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<PolicyVersionDetailDto> GetPolicyVersionAsync(string appId, string policyId, long version, CancellationToken ct) =>
        Deserialize<PolicyVersionDetailDto>((await ExecAsync(opts => _controlPlane.GetPolicyVersionAsync(new PolicyVersionRequest { AppId = appId, PolicyId = policyId, Version = version }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<ActivateVersionResponse> ActivatePolicyVersionAsync(string appId, string policyId, long version, ActivateVersionRequest req, CancellationToken ct) =>
        Deserialize<ActivateVersionResponse>((await ExecAsync(opts => _controlPlane.ActivatePolicyVersionAsync(new PolicyVersionJsonRequest { AppId = appId, PolicyId = policyId, Version = version, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<IReadOnlyList<ActivationHistoryDto>> ListPolicyActivationsAsync(string appId, string? policyId, CancellationToken ct) =>
        Deserialize<List<ActivationHistoryDto>>((await ExecAsync(opts => _controlPlane.ListPolicyActivationsAsync(new ListActivationsRequest { AppId = appId, PolicyId = policyId ?? "" }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<GenerateCedarResponse> GeneratePolicyAsync(string appId, GenerateCedarRequest req, CancellationToken ct) =>
        Deserialize<GenerateCedarResponse>((await ExecAsync(opts => _controlPlane.GeneratePolicyAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    // --- Tenants ---
    public async Task<IReadOnlyList<AppTenantSummaryDto>> ListTenantsAsync(string appId, CancellationToken ct) =>
        Deserialize<List<AppTenantSummaryDto>>((await ExecAsync(opts => _controlPlane.ListTenantsAsync(new AppScopedRequest { AppId = appId }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppTenantSummaryDto> RegisterTenantAsync(string appId, RegisterAppTenantRequest req, CancellationToken ct) =>
        Deserialize<AppTenantSummaryDto>((await ExecAsync(opts => _controlPlane.RegisterTenantAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppTenantSummaryDto> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest req, CancellationToken ct) =>
        Deserialize<AppTenantSummaryDto>((await ExecAsync(opts => _controlPlane.AssignTenantPolicyAsync(new TenantScopedJsonRequest { AppId = appId, TenantId = tenantId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    // --- Entities & M2M ---
    public async Task<SyncEntitiesResponse> SyncEntitiesAsync(string appId, SyncEntitiesRequest req, CancellationToken ct) =>
        Deserialize<SyncEntitiesResponse>((await ExecAsync(opts => _controlPlane.SyncEntitiesAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<IReadOnlyList<StoredEntityDto>> ListEntitiesAsync(string appId, string? entityType, string? tenantId, CancellationToken ct) =>
        Deserialize<List<StoredEntityDto>>((await ExecAsync(opts => _controlPlane.ListEntitiesAsync(new ListEntitiesRequest { AppId = appId, EntityType = entityType ?? "", TenantId = tenantId ?? "" }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<ServicePrincipalDto> RegisterServicePrincipalAsync(string appId, RegisterServicePrincipalRequest req, CancellationToken ct) =>
        Deserialize<ServicePrincipalDto>((await ExecAsync(opts => _controlPlane.RegisterServicePrincipalAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<IReadOnlyList<M2mClientSummaryDto>> ListM2mClientsAsync(string appId, CancellationToken ct) =>
        Deserialize<List<M2mClientSummaryDto>>((await ExecAsync(opts => _controlPlane.ListM2mClientsAsync(new AppScopedRequest { AppId = appId }, opts).ResponseAsync, ct)).PayloadJson);

    // --- Roles ---
    public async Task<IReadOnlyList<RoleGrantDto>> ListRoleGrantsAsync(string appId, string? tenantId, CancellationToken ct) =>
        Deserialize<List<RoleGrantDto>>((await ExecAsync(opts => _controlPlane.ListRoleGrantsAsync(new TenantFilterRequest { AppId = appId, TenantId = tenantId ?? "" }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<RoleGrantDto> GrantPermanentRoleAsync(string appId, string principalType, string principalId, GrantRoleRequest req, CancellationToken ct) =>
        Deserialize<RoleGrantDto>((await ExecAsync(opts => _controlPlane.GrantPermanentRoleAsync(new PrincipalScopedJsonRequest { AppId = appId, PrincipalType = principalType, PrincipalId = principalId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<RoleGrantDto> GrantTemporaryRoleAsync(string appId, string principalType, string principalId, GrantTemporaryRoleRequest req, CancellationToken ct) =>
        Deserialize<RoleGrantDto>((await ExecAsync(opts => _controlPlane.GrantTemporaryRoleAsync(new PrincipalScopedJsonRequest { AppId = appId, PrincipalType = principalType, PrincipalId = principalId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<bool> RevokeRoleGrantAsync(string appId, string principalType, string principalId, string grantId, CancellationToken ct) =>
        (await ExecAsync(opts => _controlPlane.RevokeRoleGrantAsync(new RevokeRoleGrantRequest { AppId = appId, PrincipalType = principalType, PrincipalId = principalId, GrantId = grantId }, opts).ResponseAsync, ct)).Success;

    // --- Audit ---
    public async Task<AuditTrailResponseDto> QueryAppAuditAsync(string appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct) =>
        Deserialize<AuditTrailResponseDto>((await ExecAsync(opts => _controlPlane.QueryAppAuditTrailAsync(new AuditQueryRequest { AppId = appId, TenantId = tenantId ?? "", Category = category ?? "", Outcome = outcome ?? "", Search = search ?? "", Limit = limit ?? 200 }, opts).ResponseAsync, ct)).PayloadJson);

    // --- App API Keys ---
    public async Task<IReadOnlyList<AppKeyMetadataDto>> ListApiKeysAsync(string appId, CancellationToken ct) =>
        Deserialize<List<AppKeyMetadataDto>>((await ExecAsync(opts => _controlPlane.ListAppApiKeysAsync(new AppScopedRequest { AppId = appId }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<CreateAppKeyResponse> CreateApiKeyAsync(string appId, CreateAppKeyRequest req, CancellationToken ct) =>
        Deserialize<CreateAppKeyResponse>((await ExecAsync(opts => _controlPlane.CreateAppApiKeyAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppKeyMetadataDto> RegisterExternalApiKeyAsync(string appId, RegisterExternalAppKeyRequest req, CancellationToken ct) =>
        Deserialize<AppKeyMetadataDto>((await ExecAsync(opts => _controlPlane.RegisterExternalAppApiKeyAsync(new AppJsonRequest { AppId = appId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppKeyMetadataDto> UpdateApiKeyPolicyAsync(string appId, string keyId, UpdateAppKeyPolicyRequest req, CancellationToken ct) =>
        Deserialize<AppKeyMetadataDto>((await ExecAsync(opts => _controlPlane.UpdateAppApiKeyPolicyAsync(new ApiKeyScopedJsonRequest { AppId = appId, KeyId = keyId, PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<bool> RevokeApiKeyAsync(string appId, string keyId, CancellationToken ct) =>
        (await ExecAsync(opts => _controlPlane.RevokeAppApiKeyAsync(new ApiKeyScopedRequest { AppId = appId, KeyId = keyId }, opts).ResponseAsync, ct)).Success;

    // --- Admin ---
    public async Task<IReadOnlyList<AppSummaryDto>> ListAppsAsync(CancellationToken ct) =>
        Deserialize<List<AppSummaryDto>>((await ExecAsync(opts => _admin.ListAppsAsync(new EmptyRpcRequest(), opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest req, CancellationToken ct) =>
        Deserialize<AppSummaryDto>((await ExecAsync(opts => _admin.RegisterAppAsync(new JsonRpcRequest { PayloadJson = Serialize(req) }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<AuditTrailResponseDto> QueryGlobalAuditAsync(string? appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct) =>
        Deserialize<AuditTrailResponseDto>((await ExecAsync(opts => _admin.QueryGlobalAuditTrailAsync(new AuditQueryRequest { AppId = appId ?? "", TenantId = tenantId ?? "", Category = category ?? "", Outcome = outcome ?? "", Search = search ?? "", Limit = limit ?? 200 }, opts).ResponseAsync, ct)).PayloadJson);

    public async Task<SystemHealthDashboardDto> GetSystemHealthAsync(CancellationToken ct) =>
        Deserialize<SystemHealthDashboardDto>((await ExecAsync(opts => _admin.GetSystemHealthAsync(new EmptyRpcRequest(), opts).ResponseAsync, ct)).PayloadJson);

    public void Dispose() => _channel.Dispose();
}
