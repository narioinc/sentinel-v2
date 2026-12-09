using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;

namespace Sentinel.Authz.Sdk;

internal interface ISentinelTransport : IDisposable
{
    // Data Plane
    Task<CanResponse> CanAsync(string appId, CanRequest req, CancellationToken ct);
    Task<CanBatchResponse> CanBatchAsync(string appId, CanBatchRequest req, CancellationToken ct);
    Task<PermissionsResponse> PermissionsAsync(string appId, PermissionsRequest req, CancellationToken ct);
    Task<ExplainResponse> ExplainAsync(string appId, ExplainRequest req, CancellationToken ct);

    // Playground
    Task<PlaygroundEvaluateResponse> PlaygroundEvaluateAsync(PlaygroundEvaluateRequest req, CancellationToken ct);
    Task<GenerateCedarResponse> PlaygroundGenerateAsync(PlaygroundGenerateRequest req, CancellationToken ct);

    // Policies
    Task<IReadOnlyList<AppPolicySummaryDto>> ListPoliciesAsync(string appId, CancellationToken ct);
    Task<AppPolicySummaryDto> CreatePolicyAsync(string appId, CreateAppPolicyRequest req, CancellationToken ct);
    Task<PublishedPolicyBundleResponse> PublishPolicyBundleAsync(string appId, string policyId, PublishPolicyBundleRequest req, CancellationToken ct);
    Task<IReadOnlyList<PolicyVersionSummaryDto>> ListPolicyVersionsAsync(string appId, string policyId, CancellationToken ct);
    Task<PolicyVersionDetailDto> GetPolicyVersionAsync(string appId, string policyId, long version, CancellationToken ct);
    Task<ActivateVersionResponse> ActivatePolicyVersionAsync(string appId, string policyId, long version, ActivateVersionRequest req, CancellationToken ct);
    Task<IReadOnlyList<ActivationHistoryDto>> ListPolicyActivationsAsync(string appId, string? policyId, CancellationToken ct);
    Task<GenerateCedarResponse> GeneratePolicyAsync(string appId, GenerateCedarRequest req, CancellationToken ct);

    // Tenants
    Task<IReadOnlyList<AppTenantSummaryDto>> ListTenantsAsync(string appId, CancellationToken ct);
    Task<AppTenantSummaryDto> RegisterTenantAsync(string appId, RegisterAppTenantRequest req, CancellationToken ct);
    Task<AppTenantSummaryDto> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest req, CancellationToken ct);

    // Entities & M2M
    Task<SyncEntitiesResponse> SyncEntitiesAsync(string appId, SyncEntitiesRequest req, CancellationToken ct);
    Task<IReadOnlyList<StoredEntityDto>> ListEntitiesAsync(string appId, string? entityType, string? tenantId, CancellationToken ct);
    Task<ServicePrincipalDto> RegisterServicePrincipalAsync(string appId, RegisterServicePrincipalRequest req, CancellationToken ct);
    Task<IReadOnlyList<M2mClientSummaryDto>> ListM2mClientsAsync(string appId, CancellationToken ct);

    // Roles
    Task<IReadOnlyList<RoleGrantDto>> ListRoleGrantsAsync(string appId, string? tenantId, CancellationToken ct);
    Task<RoleGrantDto> GrantPermanentRoleAsync(string appId, string principalType, string principalId, GrantRoleRequest req, CancellationToken ct);
    Task<RoleGrantDto> GrantTemporaryRoleAsync(string appId, string principalType, string principalId, GrantTemporaryRoleRequest req, CancellationToken ct);
    Task<bool> RevokeRoleGrantAsync(string appId, string principalType, string principalId, string grantId, CancellationToken ct);

    // Audit
    Task<AuditTrailResponseDto> QueryAppAuditAsync(string appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct);

    // App API Keys
    Task<IReadOnlyList<AppKeyMetadataDto>> ListApiKeysAsync(string appId, CancellationToken ct);
    Task<CreateAppKeyResponse> CreateApiKeyAsync(string appId, CreateAppKeyRequest req, CancellationToken ct);
    Task<AppKeyMetadataDto> RegisterExternalApiKeyAsync(string appId, RegisterExternalAppKeyRequest req, CancellationToken ct);
    Task<AppKeyMetadataDto> UpdateApiKeyPolicyAsync(string appId, string keyId, UpdateAppKeyPolicyRequest req, CancellationToken ct);
    Task<bool> RevokeApiKeyAsync(string appId, string keyId, CancellationToken ct);

    // Admin
    Task<IReadOnlyList<AppSummaryDto>> ListAppsAsync(CancellationToken ct);
    Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest req, CancellationToken ct);
    Task<AuditTrailResponseDto> QueryGlobalAuditAsync(string? appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct);
    Task<SystemHealthDashboardDto> GetSystemHealthAsync(CancellationToken ct);
}

internal sealed class HttpSentinelTransport : ISentinelTransport
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http;
    private readonly SentinelClientOptions _options;
    private readonly SentinelSdkDiagnostics _diag;

    public HttpSentinelTransport(SentinelClientOptions options)
    {
        _options = options;
        _diag = new SentinelSdkDiagnostics(options);
        _http = options.HttpMessageHandler is not null
            ? new HttpClient(options.HttpMessageHandler, disposeHandler: false)
            : new HttpClient();
        _http.BaseAddress = new Uri(options.Endpoint.TrimEnd('/') + "/");
        _http.Timeout = options.Timeout;
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string relativePath, object? body, CancellationToken ct)
    {
        var op = $"{method.Method} {relativePath}";
        using var activity = _diag.StartSpan(method.Method.ToLowerInvariant(), relativePath);
        var sw = Stopwatch.StartNew();
        try
        {
            var jsonBody = body is not null ? JsonSerializer.Serialize(body, JsonOpts) : null;
            using var req = new HttpRequestMessage(method, relativePath.TrimStart('/'));
            await AttachAuthHeadersAsync(req, method.Method, relativePath, jsonBody, ct);
            var tp = SentinelSdkDiagnostics.CurrentTraceparent(activity);
            if (!string.IsNullOrWhiteSpace(tp) && !req.Headers.Contains("traceparent"))
                req.Headers.TryAddWithoutValidation("traceparent", tp);
            _diag.LogTraceStart(op, relativePath, tp);

            if (jsonBody is not null)
                req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");

            using var resp = await _http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                var errText = await resp.Content.ReadAsStringAsync(ct);
                var mapped = SentinelErrorMapper.FromHttp(resp.StatusCode, errText);
                _diag.LogFailure(op, relativePath, sw.Elapsed.TotalMilliseconds, mapped, (int)resp.StatusCode, activity);
                throw mapped;
            }

            var result = (await resp.Content.ReadFromJsonAsync<T>(JsonOpts, ct))!;
            _diag.LogSuccess(op, relativePath, sw.Elapsed.TotalMilliseconds, activity);
            return result;
        }
        catch (SentinelException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _diag.LogFailure(op, relativePath, sw.Elapsed.TotalMilliseconds, ex, null, activity);
            throw;
        }
    }

    private async Task<bool> SendDeleteAsync(string relativePath, CancellationToken ct)
    {
        using var activity = _diag.StartSpan("delete", relativePath);
        var sw = Stopwatch.StartNew();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Delete, relativePath.TrimStart('/'));
            await AttachAuthHeadersAsync(req, "DELETE", relativePath, null, ct);
            var tp = SentinelSdkDiagnostics.CurrentTraceparent(activity);
            if (!string.IsNullOrWhiteSpace(tp) && !req.Headers.Contains("traceparent"))
                req.Headers.TryAddWithoutValidation("traceparent", tp);
            _diag.LogTraceStart("DELETE", relativePath, tp);

            using var resp = await _http.SendAsync(req, ct);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                _diag.LogSuccess("DELETE", relativePath, sw.Elapsed.TotalMilliseconds, activity);
                return false;
            }
            if (!resp.IsSuccessStatusCode)
            {
                var errText = await resp.Content.ReadAsStringAsync(ct);
                var mapped = SentinelErrorMapper.FromHttp(resp.StatusCode, errText);
                _diag.LogFailure("DELETE", relativePath, sw.Elapsed.TotalMilliseconds, mapped, (int)resp.StatusCode, activity);
                throw mapped;
            }
            _diag.LogSuccess("DELETE", relativePath, sw.Elapsed.TotalMilliseconds, activity);
            return true;
        }
        catch (SentinelException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _diag.LogFailure("DELETE", relativePath, sw.Elapsed.TotalMilliseconds, ex, null, activity);
            throw;
        }
    }

    private async Task AttachAuthHeadersAsync(HttpRequestMessage req, string method, string path, string? body, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
            req.Headers.TryAddWithoutValidation("X-Api-Key", _options.ApiKey);
        if (_options.BearerTokenProvider is not null)
        {
            var token = await _options.BearerTokenProvider(ct);
            if (!string.IsNullOrWhiteSpace(token))
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        if (!string.IsNullOrWhiteSpace(_options.PlatformAdminKey))
            req.Headers.TryAddWithoutValidation("X-Platform-Admin-Key", _options.PlatformAdminKey);
        if (!string.IsNullOrWhiteSpace(_options.OAuthClientId))
            req.Headers.TryAddWithoutValidation("X-OAuth-Client-Id", _options.OAuthClientId);
        if (_options.AuthHeadersProvider is not null)
        {
            var custom = await _options.AuthHeadersProvider(new SentinelRequestContext(method, path, body, SentinelTransport.Http), ct);
            foreach (var kv in custom)
                req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }
    }

    public Task<CanResponse> CanAsync(string appId, CanRequest req, CancellationToken ct) =>
        SendAsync<CanResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/authorize/can", req, ct);
    public Task<CanBatchResponse> CanBatchAsync(string appId, CanBatchRequest req, CancellationToken ct) =>
        SendAsync<CanBatchResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/authorize/can-batch", req, ct);
    public Task<PermissionsResponse> PermissionsAsync(string appId, PermissionsRequest req, CancellationToken ct) =>
        SendAsync<PermissionsResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/authorize/permissions", req, ct);
    public Task<ExplainResponse> ExplainAsync(string appId, ExplainRequest req, CancellationToken ct) =>
        SendAsync<ExplainResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/authorize/explain", req, ct);

    public Task<PlaygroundEvaluateResponse> PlaygroundEvaluateAsync(PlaygroundEvaluateRequest req, CancellationToken ct) =>
        SendAsync<PlaygroundEvaluateResponse>(HttpMethod.Post, "/api/v1/playground/evaluate", req, ct);
    public Task<GenerateCedarResponse> PlaygroundGenerateAsync(PlaygroundGenerateRequest req, CancellationToken ct) =>
        SendAsync<GenerateCedarResponse>(HttpMethod.Post, "/api/v1/playground/generate", req, ct);

    public Task<IReadOnlyList<AppPolicySummaryDto>> ListPoliciesAsync(string appId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<AppPolicySummaryDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/policies", null, ct);
    public Task<AppPolicySummaryDto> CreatePolicyAsync(string appId, CreateAppPolicyRequest req, CancellationToken ct) =>
        SendAsync<AppPolicySummaryDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/policies", req, ct);
    public Task<PublishedPolicyBundleResponse> PublishPolicyBundleAsync(string appId, string policyId, PublishPolicyBundleRequest req, CancellationToken ct) =>
        SendAsync<PublishedPolicyBundleResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/policies/{policyId}/bundles", req, ct);
    public Task<IReadOnlyList<PolicyVersionSummaryDto>> ListPolicyVersionsAsync(string appId, string policyId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<PolicyVersionSummaryDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/policies/{policyId}/versions", null, ct);
    public Task<PolicyVersionDetailDto> GetPolicyVersionAsync(string appId, string policyId, long version, CancellationToken ct) =>
        SendAsync<PolicyVersionDetailDto>(HttpMethod.Get, $"/api/v1/apps/{appId}/policies/{policyId}/versions/{version}", null, ct);
    public Task<ActivateVersionResponse> ActivatePolicyVersionAsync(string appId, string policyId, long version, ActivateVersionRequest req, CancellationToken ct) =>
        SendAsync<ActivateVersionResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/policies/{policyId}/versions/{version}/activate", req, ct);
    public Task<IReadOnlyList<ActivationHistoryDto>> ListPolicyActivationsAsync(string appId, string? policyId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<ActivationHistoryDto>>(HttpMethod.Get,
            string.IsNullOrWhiteSpace(policyId) ? $"/api/v1/apps/{appId}/policy-bundles/activations" : $"/api/v1/apps/{appId}/policy-bundles/activations?policyId={Uri.EscapeDataString(policyId)}",
            null, ct);
    public Task<GenerateCedarResponse> GeneratePolicyAsync(string appId, GenerateCedarRequest req, CancellationToken ct) =>
        SendAsync<GenerateCedarResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/policies/generate", req, ct);

    public Task<IReadOnlyList<AppTenantSummaryDto>> ListTenantsAsync(string appId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<AppTenantSummaryDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/tenants", null, ct);
    public Task<AppTenantSummaryDto> RegisterTenantAsync(string appId, RegisterAppTenantRequest req, CancellationToken ct) =>
        SendAsync<AppTenantSummaryDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/tenants", req, ct);
    public Task<AppTenantSummaryDto> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest req, CancellationToken ct) =>
        SendAsync<AppTenantSummaryDto>(HttpMethod.Put, $"/api/v1/apps/{appId}/tenants/{tenantId}/policy", req, ct);

    public Task<SyncEntitiesResponse> SyncEntitiesAsync(string appId, SyncEntitiesRequest req, CancellationToken ct) =>
        SendAsync<SyncEntitiesResponse>(HttpMethod.Put, $"/api/v1/apps/{appId}/entities", req, ct);
    public Task<IReadOnlyList<StoredEntityDto>> ListEntitiesAsync(string appId, string? entityType, string? tenantId, CancellationToken ct)
    {
        var qs = BuildQuery(("entityType", entityType), ("tenantId", tenantId));
        return SendAsync<IReadOnlyList<StoredEntityDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/entities{qs}", null, ct);
    }
    public Task<ServicePrincipalDto> RegisterServicePrincipalAsync(string appId, RegisterServicePrincipalRequest req, CancellationToken ct) =>
        SendAsync<ServicePrincipalDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/service-principals", req, ct);
    public Task<IReadOnlyList<M2mClientSummaryDto>> ListM2mClientsAsync(string appId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<M2mClientSummaryDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/m2m-clients", null, ct);

    public Task<IReadOnlyList<RoleGrantDto>> ListRoleGrantsAsync(string appId, string? tenantId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<RoleGrantDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/role-grants{BuildQuery(("tenantId", tenantId))}", null, ct);
    public Task<RoleGrantDto> GrantPermanentRoleAsync(string appId, string principalType, string principalId, GrantRoleRequest req, CancellationToken ct) =>
        SendAsync<RoleGrantDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/principals/{principalType}/{principalId}/roles", req, ct);
    public Task<RoleGrantDto> GrantTemporaryRoleAsync(string appId, string principalType, string principalId, GrantTemporaryRoleRequest req, CancellationToken ct) =>
        SendAsync<RoleGrantDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/principals/{principalType}/{principalId}/temporary-roles", req, ct);
    public Task<bool> RevokeRoleGrantAsync(string appId, string principalType, string principalId, string grantId, CancellationToken ct) =>
        SendDeleteAsync($"/api/v1/apps/{appId}/principals/{principalType}/{principalId}/role-grants/{grantId}", ct);

    public Task<AuditTrailResponseDto> QueryAppAuditAsync(string appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct)
    {
        var qs = BuildQuery(("tenantId", tenantId), ("category", category), ("outcome", outcome), ("search", search), ("limit", limit?.ToString()));
        return SendAsync<AuditTrailResponseDto>(HttpMethod.Get, $"/api/v1/apps/{appId}/audit-trail{qs}", null, ct);
    }

    public Task<IReadOnlyList<AppKeyMetadataDto>> ListApiKeysAsync(string appId, CancellationToken ct) =>
        SendAsync<IReadOnlyList<AppKeyMetadataDto>>(HttpMethod.Get, $"/api/v1/apps/{appId}/api-keys", null, ct);
    public Task<CreateAppKeyResponse> CreateApiKeyAsync(string appId, CreateAppKeyRequest req, CancellationToken ct) =>
        SendAsync<CreateAppKeyResponse>(HttpMethod.Post, $"/api/v1/apps/{appId}/api-keys", req, ct);
    public Task<AppKeyMetadataDto> RegisterExternalApiKeyAsync(string appId, RegisterExternalAppKeyRequest req, CancellationToken ct) =>
        SendAsync<AppKeyMetadataDto>(HttpMethod.Post, $"/api/v1/apps/{appId}/api-keys/external", req, ct);
    public Task<AppKeyMetadataDto> UpdateApiKeyPolicyAsync(string appId, string keyId, UpdateAppKeyPolicyRequest req, CancellationToken ct) =>
        SendAsync<AppKeyMetadataDto>(HttpMethod.Put, $"/api/v1/apps/{appId}/api-keys/{keyId}/policy", req, ct);
    public Task<bool> RevokeApiKeyAsync(string appId, string keyId, CancellationToken ct) =>
        SendDeleteAsync($"/api/v1/apps/{appId}/api-keys/{keyId}", ct);

    public Task<IReadOnlyList<AppSummaryDto>> ListAppsAsync(CancellationToken ct) =>
        SendAsync<IReadOnlyList<AppSummaryDto>>(HttpMethod.Get, "/api/v1/admin/apps", null, ct);
    public Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest req, CancellationToken ct) =>
        SendAsync<AppSummaryDto>(HttpMethod.Post, "/api/v1/admin/apps", req, ct);
    public Task<AuditTrailResponseDto> QueryGlobalAuditAsync(string? appId, string? tenantId, string? category, string? outcome, string? search, int? limit, CancellationToken ct)
    {
        var qs = BuildQuery(("appId", appId), ("tenantId", tenantId), ("category", category), ("outcome", outcome), ("search", search), ("limit", limit?.ToString()));
        return SendAsync<AuditTrailResponseDto>(HttpMethod.Get, $"/api/v1/admin/audit-trail{qs}", null, ct);
    }
    public Task<SystemHealthDashboardDto> GetSystemHealthAsync(CancellationToken ct) =>
        SendAsync<SystemHealthDashboardDto>(HttpMethod.Get, "/api/v1/admin/health/components", null, ct);

    private static string BuildQuery(params (string Key, string? Value)[] items)
    {
        var pairs = items
            .Where(x => !string.IsNullOrWhiteSpace(x.Value))
            .Select(x => $"{Uri.EscapeDataString(x.Key)}={Uri.EscapeDataString(x.Value!)}")
            .ToList();
        return pairs.Count == 0 ? "" : "?" + string.Join("&", pairs);
    }

    public void Dispose() => _http.Dispose();
}
