using System.Text.Json;
using Grpc.Core;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Infrastructure.Health;

namespace Platform.Authz.Api.Grpc;

internal static class GrpcJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static T DeserializeRequired<T>(string? json, string fieldName = "payload_json")
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new AuthzValidationException($"'{fieldName}' is required.");

        return JsonSerializer.Deserialize<T>(json, Options)
            ?? throw new AuthzValidationException($"Failed to parse '{fieldName}' as {typeof(T).Name}.");
    }

    public static IReadOnlyDictionary<string, object?>? DeserializeOptionalMap(string? json) =>
        string.IsNullOrWhiteSpace(json)
            ? null
            : JsonSerializer.Deserialize<Dictionary<string, object?>>(json, Options);

    public static IReadOnlyList<EntityInputDto>? DeserializeOptionalEntities(string? json) =>
        string.IsNullOrWhiteSpace(json)
            ? null
            : JsonSerializer.Deserialize<List<EntityInputDto>>(json, Options);

    public static JsonRpcResponse ToResponse<T>(T value) =>
        new() { PayloadJson = JsonSerializer.Serialize(value, Options) };

    public static string? NullIfEmpty(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

// ============================================================================
// 1. AuthzDataPlane (CheckCan, CheckCanBatch, GetPermissions, ExplainDecision)
// ============================================================================
public sealed class AuthzDataPlaneGrpcService(
    IAuthorizationEngine engine,
    IAuthzStore store) : AuthzDataPlane.AuthzDataPlaneBase
{
    public override async Task<DataPlaneCanResponse> CheckCan(DataPlaneCanRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "check", allowRegisteredM2m: true);

        var canReq = new CanRequest(
            Principal: MapPrincipal(request.Principal),
            Action: request.Action,
            Resource: MapResource(request.Resource),
            Context: GrpcJson.DeserializeOptionalMap(request.ContextJson),
            AdditionalEntities: GrpcJson.DeserializeOptionalEntities(request.AdditionalEntitiesJson),
            TenantId: GrpcJson.NullIfEmpty(request.TenantId));

        var res = await engine.CheckCanAsync(request.AppId, canReq, context.CancellationToken);
        var reply = new DataPlaneCanResponse
        {
            Allowed = res.Allowed,
            Decision = res.Decision,
            PolicyVersion = res.PolicyVersion,
            EvaluationDurationMs = res.EvaluationDurationMs,
            PolicyId = res.PolicyId ?? ""
        };
        reply.DeterminingPolicies.AddRange(res.DeterminingPolicies);
        reply.Errors.AddRange(res.Errors);
        return reply;
    }

    public override async Task<DataPlaneCanBatchResponse> CheckCanBatch(DataPlaneCanBatchRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "check", allowRegisteredM2m: true);

        var batchReq = new CanBatchRequest(
            Principal: MapPrincipal(request.Principal),
            Items: request.Items.Select(i => new CanBatchItemDto(
                i.CorrelationId,
                i.Action,
                MapResource(i.Resource))).ToList(),
            Context: GrpcJson.DeserializeOptionalMap(request.ContextJson),
            TenantId: GrpcJson.NullIfEmpty(request.TenantId));

        var res = await engine.CheckCanBatchAsync(request.AppId, batchReq, context.CancellationToken);
        var reply = new DataPlaneCanBatchResponse
        {
            PolicyVersion = res.PolicyVersion,
            EvaluationDurationMs = res.EvaluationDurationMs,
            PolicyId = res.PolicyId ?? ""
        };
        foreach (var item in res.Results)
        {
            var gItem = new DataPlaneCanBatchItemResult
            {
                CorrelationId = item.CorrelationId,
                Allowed = item.Allowed,
                Decision = item.Allowed ? "Allow" : "Deny"
            };
            gItem.DeterminingPolicies.AddRange(item.DeterminingPolicies);
            reply.Results.Add(gItem);
        }
        return reply;
    }

    public override async Task<DataPlanePermissionsResponse> GetPermissions(DataPlanePermissionsRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "check", allowRegisteredM2m: true);

        var permReq = new PermissionsRequest(
            Principal: MapPrincipal(request.Principal),
            Resource: MapResource(request.Resource),
            Context: GrpcJson.DeserializeOptionalMap(request.ContextJson),
            FilterActions: request.CandidateActions.Count > 0 ? request.CandidateActions.ToList() : null,
            IncludeDeniedDiagnostics: true,
            TenantId: GrpcJson.NullIfEmpty(request.TenantId));

        var res = await engine.GetPermissionsOnResourceAsync(request.AppId, permReq, context.CancellationToken);
        var reply = new DataPlanePermissionsResponse
        {
            PolicyVersion = res.PolicyVersion,
            EvaluationDurationMs = res.EvaluationDurationMs,
            PolicyId = res.PolicyId ?? ""
        };
        reply.AllowedActions.AddRange(res.Permissions);
        if (res.Denied is not null)
            reply.DeniedActions.AddRange(res.Denied.Keys);
        return reply;
    }

    public override async Task<DataPlaneExplainResponse> ExplainDecision(DataPlaneExplainRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "explain", allowRegisteredM2m: true);

        var expReq = new ExplainRequest(
            Principal: MapPrincipal(request.Principal),
            Action: request.Action,
            Resource: MapResource(request.Resource),
            Context: GrpcJson.DeserializeOptionalMap(request.ContextJson),
            AdditionalEntities: GrpcJson.DeserializeOptionalEntities(request.AdditionalEntitiesJson),
            TenantId: GrpcJson.NullIfEmpty(request.TenantId));

        var res = await engine.ExplainDecisionAsync(request.AppId, expReq, context.CancellationToken);
        return new DataPlaneExplainResponse
        {
            Allowed = res.Allowed,
            Decision = res.Decision,
            PolicyVersion = res.PolicyVersion,
            ExplainJson = JsonSerializer.Serialize(res, GrpcJson.Options)
        };
    }

    private static PrincipalCheckInputDto MapPrincipal(PrincipalInput? p)
    {
        if (p is null) throw new AuthzValidationException("'principal' is required.");
        return new PrincipalCheckInputDto(
            Type: p.Type,
            Id: p.Id,
            Roles: p.Roles.Count > 0 ? p.Roles.ToList() : null,
            Attributes: GrpcJson.DeserializeOptionalMap(p.AttributesJson));
    }

    private static ResourceCheckInputDto MapResource(ResourceInput? r)
    {
        if (r is null) throw new AuthzValidationException("'resource' is required.");
        return new ResourceCheckInputDto(
            Type: r.Type,
            Id: r.Id,
            Parents: r.Parents.Count > 0
                ? r.Parents.Select(parent => new EntityRefDto(parent.Type, parent.Id)).ToList()
                : null,
            Attributes: GrpcJson.DeserializeOptionalMap(r.AttributesJson));
    }
}

// ============================================================================
// 2. AuthzPlayground (Stateless Sandbox Evaluate & AI Generate)
// ============================================================================
public sealed class AuthzPlaygroundGrpcService(
    IAuthorizationEngine engine,
    INaturalLanguageCedarGenerator generator) : AuthzPlayground.AuthzPlaygroundBase
{
    public override async Task<JsonRpcResponse> Evaluate(JsonRpcRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlaygroundPermission(context, "evaluate");
        var dto = GrpcJson.DeserializeRequired<PlaygroundEvaluateRequest>(request.PayloadJson);
        var res = await engine.EvaluatePlaygroundAsync(dto, context.CancellationToken);
        return GrpcJson.ToResponse(res);
    }

    public override async Task<JsonRpcResponse> Generate(JsonRpcRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlaygroundPermission(context, "generate");
        var dto = GrpcJson.DeserializeRequired<PlaygroundGenerateRequest>(request.PayloadJson);
        var res = await generator.GenerateStatelessAsync(dto, context.CancellationToken);
        return GrpcJson.ToResponse(res);
    }
}

// ============================================================================
// 3. AuthzControlPlane (Full 1:1 Parity with /api/v1/apps/{appId}/*)
// ============================================================================
public sealed class AuthzControlPlaneGrpcService(
    IAuthzStore store,
    PolicyLifecycleService lifecycle,
    PrincipalManagementService principals,
    AppKeyManagementService keyService,
    INaturalLanguageCedarGenerator generator,
    PolicyGovernanceService governance) : AuthzControlPlane.AuthzControlPlaneBase
{
    // --- Policies & Bundles ---
    public override async Task<JsonRpcResponse> ListPolicies(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read");
        return GrpcJson.ToResponse(await lifecycle.ListPoliciesAsync(request.AppId, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> CreatePolicy(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "write");
        var dto = GrpcJson.DeserializeRequired<CreateAppPolicyRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await lifecycle.CreatePolicyAsync(request.AppId, dto, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> PublishPolicyBundle(PolicyScopedJsonRequest request, ServerCallContext context)
    {
        var policyId = string.IsNullOrWhiteSpace(request.PolicyId) ? "default" : request.PolicyId;
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "write", policyId);
        var dto = GrpcJson.DeserializeRequired<PublishPolicyBundleRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-developer");
        return GrpcJson.ToResponse(await lifecycle.PublishBundleAsync(request.AppId, dto, actor, context.CancellationToken, policyId));
    }

    public override async Task<JsonRpcResponse> ListPolicyVersions(PolicyScopedRequest request, ServerCallContext context)
    {
        var policyId = string.IsNullOrWhiteSpace(request.PolicyId) ? "default" : request.PolicyId;
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read", policyId);
        return GrpcJson.ToResponse(await lifecycle.ListVersionsAsync(request.AppId, context.CancellationToken, policyId));
    }

    public override async Task<JsonRpcResponse> GetPolicyVersion(PolicyVersionRequest request, ServerCallContext context)
    {
        var policyId = string.IsNullOrWhiteSpace(request.PolicyId) ? "default" : request.PolicyId;
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read", policyId);
        return GrpcJson.ToResponse(await lifecycle.GetVersionDetailAsync(request.AppId, request.Version, context.CancellationToken, policyId));
    }

    public override async Task<JsonRpcResponse> ActivatePolicyVersion(PolicyVersionJsonRequest request, ServerCallContext context)
    {
        var policyId = string.IsNullOrWhiteSpace(request.PolicyId) ? "default" : request.PolicyId;
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "policies", "activate", policyId, requirePlatformAdminForNonKeyCallers: true);
        var dto = GrpcJson.DeserializeRequired<ActivateVersionRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "platform-admin");
        return GrpcJson.ToResponse(await lifecycle.ActivateExistingVersionAsync(request.AppId, request.Version, dto, actor, context.CancellationToken, policyId));
    }

    public override async Task<JsonRpcResponse> ListPolicyActivations(ListActivationsRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read");
        return GrpcJson.ToResponse(await lifecycle.ListActivationHistoryAsync(request.AppId, context.CancellationToken, GrpcJson.NullIfEmpty(request.PolicyId)));
    }

    public override async Task<JsonRpcResponse> GeneratePolicy(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "generate");
        var dto = GrpcJson.DeserializeRequired<GenerateCedarRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await generator.GenerateAsync(request.AppId, dto, context.CancellationToken));
    }

    // --- App Sub-Tenants ---
    public override async Task<JsonRpcResponse> ListTenants(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "tenants", "read");
        return GrpcJson.ToResponse(await lifecycle.ListTenantsAsync(request.AppId, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> RegisterTenant(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "tenants", "write");
        var dto = GrpcJson.DeserializeRequired<RegisterAppTenantRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await lifecycle.RegisterOrUpdateTenantAsync(request.AppId, dto, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> AssignTenantPolicy(TenantScopedJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "tenants", "write", request.TenantId);
        var dto = GrpcJson.DeserializeRequired<AssignTenantPolicyRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await lifecycle.AssignTenantPolicyAsync(request.AppId, request.TenantId, dto, context.CancellationToken));
    }

    // --- PIP Entities & M2M ---
    public override async Task<JsonRpcResponse> SyncEntities(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "entities", "write");
        var dto = GrpcJson.DeserializeRequired<SyncEntitiesRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await principals.SyncEntitiesAsync(request.AppId, dto, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> ListEntities(ListEntitiesRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "entities", "read");
        return GrpcJson.ToResponse(await store.ListEntitiesAsync(
            request.AppId, GrpcJson.NullIfEmpty(request.EntityType), context.CancellationToken, GrpcJson.NullIfEmpty(request.TenantId)));
    }

    public override async Task<JsonRpcResponse> RegisterServicePrincipal(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "entities", "write");
        var dto = GrpcJson.DeserializeRequired<RegisterServicePrincipalRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-admin");
        return GrpcJson.ToResponse(await principals.RegisterServicePrincipalAsync(request.AppId, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> ListM2mClients(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "entities", "read");
        return GrpcJson.ToResponse(await store.ListM2mClientsAsync(request.AppId, context.CancellationToken));
    }

    // --- Role Grants ---
    public override async Task<JsonRpcResponse> ListRoleGrants(TenantFilterRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "roles", "read");
        return GrpcJson.ToResponse(await principals.ListAppRoleGrantsAsync(
            request.AppId, context.CancellationToken, GrpcJson.NullIfEmpty(request.TenantId)));
    }

    public override async Task<JsonRpcResponse> GrantPermanentRole(PrincipalScopedJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "roles", "write");
        var dto = GrpcJson.DeserializeRequired<GrantRoleRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-admin");
        return GrpcJson.ToResponse(await principals.GrantPermanentRoleAsync(
            request.AppId, request.PrincipalType, request.PrincipalId, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> GrantTemporaryRole(PrincipalScopedJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "roles", "write");
        var dto = GrpcJson.DeserializeRequired<GrantTemporaryRoleRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-admin");
        return GrpcJson.ToResponse(await principals.GrantTemporaryRoleAsync(
            request.AppId, request.PrincipalType, request.PrincipalId, dto, actor, context.CancellationToken));
    }

    public override async Task<BoolRpcResponse> RevokeRoleGrant(RevokeRoleGrantRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "roles", "delete");
        var revoked = await principals.RevokeRoleGrantAsync(
            request.AppId, request.PrincipalType, request.PrincipalId, request.GrantId, context.CancellationToken);
        return new BoolRpcResponse { Success = revoked };
    }

    // --- Audit Trail ---
    public override async Task<JsonRpcResponse> QueryAppAuditTrail(AuditQueryRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "audit", "read");
        var res = await store.QueryAuditTrailAsync(
            request.AppId,
            GrpcJson.NullIfEmpty(request.Category),
            GrpcJson.NullIfEmpty(request.Outcome),
            GrpcJson.NullIfEmpty(request.Search),
            request.Limit > 0 ? request.Limit : 200,
            context.CancellationToken,
            GrpcJson.NullIfEmpty(request.TenantId));
        return GrpcJson.ToResponse(res);
    }

    // --- Scoped App API Keys ---
    public override async Task<JsonRpcResponse> ListAppApiKeys(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "keys", "read");
        return GrpcJson.ToResponse(await keyService.ListKeysAsync(request.AppId, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> CreateAppApiKey(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "keys", "write");
        var dto = GrpcJson.DeserializeRequired<CreateAppKeyRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-admin");
        return GrpcJson.ToResponse(await keyService.CreateKeyAsync(request.AppId, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> RegisterExternalAppApiKey(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "keys", "write");
        var dto = GrpcJson.DeserializeRequired<RegisterExternalAppKeyRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-admin");
        return GrpcJson.ToResponse(await keyService.RegisterExternalKeyAsync(request.AppId, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> UpdateAppApiKeyPolicy(ApiKeyScopedJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "keys", "write", request.KeyId);
        var dto = GrpcJson.DeserializeRequired<UpdateAppKeyPolicyRequest>(request.PayloadJson);
        var updated = await keyService.UpdateKeyPolicyAsync(request.AppId, request.KeyId, dto, context.CancellationToken)
            ?? throw new KeyNotFoundException($"API key '{request.KeyId}' was not found for app '{request.AppId}'.");
        return GrpcJson.ToResponse(updated);
    }

    public override async Task<BoolRpcResponse> RevokeAppApiKey(ApiKeyScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "keys", "delete", request.KeyId);
        var revoked = await keyService.RevokeKeyAsync(request.AppId, request.KeyId, context.CancellationToken);
        return new BoolRpcResponse { Success = revoked };
    }

    // --- Governance: What-If Replay, Optional 4-Eyes Approvals, Audit Hash Chain & SIEM Export ---
    public override async Task<JsonRpcResponse> ReplayPolicyVersion(PolicyVersionJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read", request.PolicyId);
        var dto = string.IsNullOrWhiteSpace(request.PayloadJson)
            ? new PolicyReplayRequest()
            : GrpcJson.DeserializeRequired<PolicyReplayRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await governance.ReplayHistoricalAuditAsync(request.AppId, request.PolicyId, request.Version, dto, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> GetGovernanceSettings(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read");
        return GrpcJson.ToResponse(await governance.GetGovernanceSettingsAsync(request.AppId, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> UpdateGovernanceSettings(AppJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "activate", requirePlatformAdminForNonKeyCallers: true);
        var dto = GrpcJson.DeserializeRequired<UpdateAppGovernanceSettingsRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "platform-admin");
        return GrpcJson.ToResponse(await governance.UpdateGovernanceSettingsAsync(request.AppId, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> SubmitPolicyApproval(PolicyVersionJsonRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "write", request.PolicyId);
        var dto = string.IsNullOrWhiteSpace(request.PayloadJson)
            ? new CreatePolicyApprovalRequest()
            : GrpcJson.DeserializeRequired<CreatePolicyApprovalRequest>(request.PayloadJson);
        var actor = GrpcAuthorizationHelper.GetActorName(context, "app-developer");
        return GrpcJson.ToResponse(await governance.SubmitApprovalRequestAsync(request.AppId, request.PolicyId, request.Version, dto, actor, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> ListPolicyApprovals(AppScopedRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "read");
        return GrpcJson.ToResponse(await governance.ListApprovalRequestsAsync(request.AppId, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> ApprovePolicyApproval(ApprovalDecisionRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "activate", requirePlatformAdminForNonKeyCallers: true);
        var dto = string.IsNullOrWhiteSpace(request.PayloadJson)
            ? new ReviewPolicyApprovalRequest()
            : GrpcJson.DeserializeRequired<ReviewPolicyApprovalRequest>(request.PayloadJson);
        var reviewer = GrpcAuthorizationHelper.GetActorName(context, "platform-admin");
        try
        {
            return GrpcJson.ToResponse(await governance.ApproveRequestAsync(request.AppId, request.ApprovalId, reviewer, dto, context.CancellationToken));
        }
        catch (InvalidOperationException ex)
        {
            throw new RpcException(new Status(StatusCode.FailedPrecondition, ex.Message));
        }
    }

    public override async Task<JsonRpcResponse> RejectPolicyApproval(ApprovalDecisionRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "policies", "activate", requirePlatformAdminForNonKeyCallers: true);
        var dto = string.IsNullOrWhiteSpace(request.PayloadJson)
            ? new ReviewPolicyApprovalRequest()
            : GrpcJson.DeserializeRequired<ReviewPolicyApprovalRequest>(request.PayloadJson);
        var reviewer = GrpcAuthorizationHelper.GetActorName(context, "platform-admin");
        return GrpcJson.ToResponse(await governance.RejectRequestAsync(request.AppId, request.ApprovalId, reviewer, dto, context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> VerifyAuditChain(AuditVerifyRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "audit", "read");
        var limit = request.Limit > 0 ? request.Limit : 500;
        var (_, verification) = await governance.BuildAndVerifyAuditChainAsync(request.AppId, limit, persistCheckpoint: true, context.CancellationToken);
        return GrpcJson.ToResponse(verification);
    }

    public override async Task<AuditExportResponse> ExportAuditTrail(AuditExportRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(context, store, request.AppId, "audit", "read");
        var limit = request.Limit > 0 ? request.Limit : 500;
        var (chained, _) = await governance.BuildAndVerifyAuditChainAsync(request.AppId, limit, persistCheckpoint: false, context.CancellationToken);
        var fmt = (string.IsNullOrWhiteSpace(request.Format) ? "ndjson" : request.Format).Trim().ToLowerInvariant();
        if (fmt == "csv")
        {
            return new AuditExportResponse
            {
                ContentType = "text/csv; charset=utf-8",
                Payload = PolicyGovernanceService.FormatAuditAsCsv(chained)
            };
        }
        return new AuditExportResponse
        {
            ContentType = "application/x-ndjson; charset=utf-8",
            Payload = PolicyGovernanceService.FormatAuditAsNdjson(chained)
        };
    }
}

// ============================================================================
// 4. AuthzAdmin (Platform.Admin Only — 1:1 Parity with /api/v1/admin/*)
// ============================================================================
public sealed class AuthzAdminGrpcService(
    PolicyLifecycleService lifecycle,
    IAuthzStore store,
    SystemHealthService healthService,
    OtelDiagnosticsService otelDiagnostics) : AuthzAdmin.AuthzAdminBase
{
    public override async Task<JsonRpcResponse> ListApps(EmptyRpcRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlatformAdmin(context);
        var authUser = context.GetHttpContext().Items[UserSessionAuthHandler.UserItemKey] as AuthenticatedUserDto;
        return GrpcJson.ToResponse(await lifecycle.ListAppsWithSummaryAsync(context.CancellationToken, authUser?.OrgId));
    }

    public override async Task<JsonRpcResponse> RegisterApp(JsonRpcRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlatformAdmin(context);
        var authUser = context.GetHttpContext().Items[UserSessionAuthHandler.UserItemKey] as AuthenticatedUserDto;
        var dto = GrpcJson.DeserializeRequired<RegisterAppRequest>(request.PayloadJson);
        return GrpcJson.ToResponse(await lifecycle.RegisterAppAsync(dto, context.CancellationToken, authUser?.OrgId));
    }

    public override async Task<JsonRpcResponse> QueryGlobalAuditTrail(AuditQueryRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlatformAdmin(context);
        var ct = context.CancellationToken;
        var limit = request.Limit > 0 ? request.Limit : 200;
        var appId = GrpcJson.NullIfEmpty(request.AppId);
        var category = GrpcJson.NullIfEmpty(request.Category);
        var outcome = GrpcJson.NullIfEmpty(request.Outcome);
        var search = GrpcJson.NullIfEmpty(request.Search);
        var tenantId = GrpcJson.NullIfEmpty(request.TenantId);

        if (context.GetHttpContext().Items[UserSessionAuthHandler.UserItemKey] is not AuthenticatedUserDto authUser)
        {
            var res = await store.QueryAuditTrailAsync(appId, category, outcome, search, limit, ct, tenantId);
            return GrpcJson.ToResponse(res);
        }

        var orgAppIds = (await store.ListAppsAsync(ct, authUser.OrgId))
            .Select(a => a.AppId)
            .ToHashSet(StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(appId))
        {
            if (!orgAppIds.Contains(appId))
                throw new CrossOrgAccessException($"Application '{appId}' does not belong to organization '{authUser.OrgName}'.");
            return GrpcJson.ToResponse(await store.QueryAuditTrailAsync(appId, category, outcome, search, limit, ct, tenantId));
        }

        if (orgAppIds.Count == 0)
            return GrpcJson.ToResponse(new AuditTrailResponseDto(new AuditTrailSummaryDto(0, 0, 0, 0, 0, 0, 0), []));

        var merged = new List<AuditTrailEventDto>();
        foreach (var ownedAppId in orgAppIds)
        {
            var appAudit = await store.QueryAuditTrailAsync(ownedAppId, category, outcome, search, limit, ct, tenantId);
            merged.AddRange(appAudit.Events);
        }

        var ordered = merged.OrderByDescending(e => e.TimestampUtc).Take(limit).ToList();
        var evals = ordered.Where(e => e.Category == "PolicyEvaluation").ToList();
        var avgMs = evals.Count > 0 ? evals.Where(e => e.DurationMs.HasValue).Select(e => e.DurationMs!.Value).DefaultIfEmpty(0).Average() : 0;
        var summary = new AuditTrailSummaryDto(
            ordered.Count,
            ordered.Count(e => e.Category == "PolicyChange"),
            evals.Count,
            ordered.Count(e => e.Category == "RoleGrant"),
            evals.Count(e => e.Outcome == "Allow"),
            evals.Count(e => e.Outcome == "Deny"),
            Math.Round(avgMs, 3));
        return GrpcJson.ToResponse(new AuditTrailResponseDto(summary, ordered));
    }

    public override async Task<JsonRpcResponse> GetSystemHealth(EmptyRpcRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlatformAdmin(context);
        if (context.GetHttpContext().Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto)
            throw new RpcException(new Status(StatusCode.PermissionDenied, "System health telemetry is restricted to Sentinel service administrators."));

        return GrpcJson.ToResponse(await healthService.CollectHealthAsync(context.CancellationToken));
    }

    public override async Task<JsonRpcResponse> GetOtelDiagnostics(OtelDiagnosticsRequest request, ServerCallContext context)
    {
        GrpcAuthorizationHelper.EnsurePlatformAdmin(context);
        if (context.GetHttpContext().Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto)
            throw new RpcException(new Status(StatusCode.PermissionDenied, "OpenTelemetry diagnostics are restricted to Sentinel service administrators."));

        var limit = request.Limit > 0 ? request.Limit : 100;
        double? minDuration = request.MinDurationMs > 0 ? request.MinDurationMs : null;
        return GrpcJson.ToResponse(await otelDiagnostics.CollectDiagnosticsAsync(
            GrpcJson.NullIfEmpty(request.Search),
            GrpcJson.NullIfEmpty(request.Status),
            minDuration,
            limit,
            context.CancellationToken,
            GrpcJson.NullIfEmpty(request.Service)));
    }
}
