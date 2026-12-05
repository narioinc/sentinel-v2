using System.Security.Cryptography;
using System.Text;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Application.Services;

public sealed class PolicyLifecycleService(
    IAuthzStore store,
    IPolicyBundleCompiler compiler,
    IPolicySyncNotifier syncNotifier,
    TimeProvider timeProvider)
{
    public async Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default, string? orgId = null)
    {
        if (string.IsNullOrWhiteSpace(request.AppId) || string.IsNullOrWhiteSpace(request.Namespace))
            throw new AuthzValidationException("Both 'appId' and 'namespace' are required.");

        var app = await store.RegisterAppAsync(request, ct, orgId);
        return new AppSummaryDto(
            app.AppId,
            app.Namespace,
            app.DisplayName,
            app.Description,
            app.EngineType,
            app.ActiveVersion,
            app.LatestVersion,
            TotalVersions: 0,
            IsRolledBack: false,
            app.CreatedAtUtc,
            app.UpdatedAtUtc,
            new AppMetrics24hDto(0, 0, 0));
    }

    public async Task<IReadOnlyList<AppSummaryDto>> ListAppsWithSummaryAsync(CancellationToken ct = default, string? orgId = null)
    {
        var apps = await store.ListAppsAsync(ct, orgId);
        var since = timeProvider.GetUtcNow().AddHours(-24);
        var results = new List<AppSummaryDto>(apps.Count);

        foreach (var app in apps)
        {
            var versions = await store.ListPolicyVersionsAsync(app.AppId, ct);
            var metrics = await store.GetAppMetrics24hAsync(app.AppId, since, ct);
            results.Add(new AppSummaryDto(
                app.AppId,
                app.Namespace,
                app.DisplayName,
                app.Description,
                app.EngineType,
                app.ActiveVersion,
                app.LatestVersion,
                TotalVersions: versions.Count,
                IsRolledBack: app.LatestVersion > 0 && app.ActiveVersion < app.LatestVersion,
                app.CreatedAtUtc,
                app.UpdatedAtUtc,
                metrics));
        }

        return results;
    }

    public async Task<PublishedPolicyBundleResponse> PublishBundleAsync(
        string appId,
        PublishPolicyBundleRequest request,
        string actor,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.control.publish_bundle");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", pid);
        activity?.SetTag("sentinel.actor", actor);
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var summary = compiler.ValidateAndSummarize(
            app.Namespace,
            request.Schema,
            request.Policies,
            request.Assertions);

        var checksum = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{request.Schema.Trim()}\n---\n{request.Policies.Trim()}")));

        var saved = await store.PublishNextVersionAsync(
            appId: app.AppId,
            schemaSource: request.Schema,
            normalizedSchemaJson: summary.NormalizedSchemaJson,
            policiesSource: request.Policies,
            changeNotes: request.ChangeNotes,
            checksumSha256: checksum,
            entityTypes: summary.RegisteredEntityTypes,
            actions: summary.RegisteredActions,
            actor: actor,
            ct: ct,
            policyId: pid);

        await syncNotifier.PublishActiveVersionChangedAsync(app.AppId, saved.Version, ct, pid);

        return new PublishedPolicyBundleResponse(
            AppId: app.AppId,
            AssignedVersion: saved.Version,
            ActiveVersion: saved.Version,
            LatestVersion: saved.Version,
            Namespace: app.Namespace,
            ChecksumSha256: saved.ChecksumSha256,
            RegisteredEntityTypes: saved.RegisteredEntityTypes,
            RegisteredActions: saved.RegisteredActions,
            AssertionsPassed: request.Assertions?.Count ?? 0,
            CreatedAtUtc: saved.CreatedAtUtc);
    }

    public async Task<IReadOnlyList<PolicyVersionSummaryDto>> ListVersionsAsync(
        string appId,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        var policy = await store.GetPolicyAsync(appId, pid, ct)
            ?? throw new KeyNotFoundException($"Policy '{pid}' is not registered for application '{appId}'.");

        var versions = await store.ListPolicyVersionsAsync(appId, ct, pid);
        return versions
            .OrderByDescending(v => v.Version)
            .Select(v => new PolicyVersionSummaryDto(
                Version: v.Version,
                IsActive: v.Version == policy.ActiveVersion,
                IsLatest: v.Version == policy.LatestVersion,
                ChangeNotes: v.ChangeNotes,
                ChecksumSha256: v.ChecksumSha256,
                CreatedBy: v.CreatedBy,
                CreatedAtUtc: v.CreatedAtUtc))
            .ToList();
    }

    public async Task<PolicyVersionDetailDto> GetVersionDetailAsync(
        string appId,
        long version,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");
        var policy = await store.GetPolicyAsync(appId, pid, ct)
            ?? throw new KeyNotFoundException($"Policy '{pid}' is not registered for application '{appId}'.");

        var bundle = await store.GetPolicyVersionAsync(appId, version, ct, pid)
            ?? throw new KeyNotFoundException($"Policy version v{version} not found for application '{appId}' policy '{pid}'.");

        return new PolicyVersionDetailDto(
            AppId: app.AppId,
            Namespace: app.Namespace,
            Version: bundle.Version,
            IsActive: bundle.Version == policy.ActiveVersion,
            IsLatest: bundle.Version == policy.LatestVersion,
            Schema: bundle.SchemaSource,
            Policies: bundle.PoliciesSource,
            ChangeNotes: bundle.ChangeNotes,
            ChecksumSha256: bundle.ChecksumSha256,
            RegisteredEntityTypes: bundle.RegisteredEntityTypes,
            RegisteredActions: bundle.RegisteredActions,
            CreatedBy: bundle.CreatedBy,
            CreatedAtUtc: bundle.CreatedAtUtc);
    }

    public async Task<ActivateVersionResponse> ActivateExistingVersionAsync(
        string appId,
        long targetVersion,
        ActivateVersionRequest request,
        string adminActor,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        if (string.IsNullOrWhiteSpace(request.Reason))
            throw new AuthzValidationException("An audit 'reason' is required when rolling back or activating a policy version.");

        var pid = AuthzScopes.NormalizePolicyId(policyId);
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var record = await store.ActivateVersionAsync(appId, targetVersion, request.Reason.Trim(), adminActor, ct, pid);
        await syncNotifier.PublishActiveVersionChangedAsync(appId, targetVersion, ct, pid);

        var updatedPolicy = await store.GetPolicyAsync(appId, pid, ct);
        return new ActivateVersionResponse(
            AppId: appId,
            PreviousActiveVersion: record.FromVersion,
            ActiveVersion: record.ToVersion,
            LatestVersion: updatedPolicy?.LatestVersion ?? record.ToVersion,
            ActionType: record.ActionType,
            ActivatedBy: record.ActedBy,
            Reason: record.Reason,
            ActivatedAtUtc: record.ActedAtUtc);
    }

    public async Task<IReadOnlyList<ActivationHistoryDto>> ListActivationHistoryAsync(string appId, CancellationToken ct = default, string? policyId = null)
    {
        var records = await store.ListActivationHistoryAsync(appId, ct, policyId);
        return records
            .OrderByDescending(r => r.ActedAtUtc)
            .Select(r => new ActivationHistoryDto(
                r.ActivationId,
                r.AppId,
                r.FromVersion,
                r.ToVersion,
                r.ActionType,
                r.Reason,
                r.ActedBy,
                r.ActedAtUtc,
                r.PolicyId))
            .ToList();
    }

    // --- Named Policy Profiles & App Sub-Tenants (N:1 Policy Assignment) ---

    public async Task<AppPolicySummaryDto> CreatePolicyAsync(string appId, CreateAppPolicyRequest request, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.PolicyId))
            throw new AuthzValidationException("A non-empty 'policyId' is required.");

        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var created = await store.CreatePolicyAsync(appId, request, ct);
        return new AppPolicySummaryDto(
            created.AppId, created.PolicyId, created.DisplayName, created.Description,
            created.ActiveVersion, created.LatestVersion, 0,
            created.PolicyId == app.DefaultPolicyId, false, 0,
            created.CreatedAtUtc, created.UpdatedAtUtc);
    }

    public async Task<IReadOnlyList<AppPolicySummaryDto>> ListPoliciesAsync(string appId, CancellationToken ct = default)
    {
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var policies = await store.ListPoliciesAsync(appId, ct);
        var tenants = await store.ListTenantsAsync(appId, ct);
        var tenantCounts = tenants
            .GroupBy(t => t.AssignedPolicyId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        var list = new List<AppPolicySummaryDto>(policies.Count);
        foreach (var p in policies)
        {
            var versions = await store.ListPolicyVersionsAsync(appId, ct, p.PolicyId);
            list.Add(new AppPolicySummaryDto(
                p.AppId,
                p.PolicyId,
                p.DisplayName,
                p.Description,
                p.ActiveVersion,
                p.LatestVersion,
                versions.Count,
                p.PolicyId == app.DefaultPolicyId,
                p.LatestVersion > 0 && p.ActiveVersion < p.LatestVersion,
                tenantCounts.GetValueOrDefault(p.PolicyId, 0),
                p.CreatedAtUtc,
                p.UpdatedAtUtc));
        }

        return list;
    }

    public async Task<AppTenantSummaryDto> RegisterOrUpdateTenantAsync(string appId, RegisterAppTenantRequest request, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.TenantId))
            throw new AuthzValidationException("A non-empty 'tenantId' is required.");

        var tenant = await store.UpsertTenantAsync(appId, request, ct);
        await syncNotifier.PublishTenantPolicyAssignedAsync(appId, tenant.TenantId, tenant.AssignedPolicyId, tenant.PinnedVersion, tenant.Status, ct);
        var policy = await store.GetPolicyAsync(appId, tenant.AssignedPolicyId, ct);
        var effectiveVer = tenant.PinnedVersion ?? policy?.ActiveVersion ?? 0;
        return new AppTenantSummaryDto(
            tenant.AppId, tenant.TenantId, tenant.DisplayName, tenant.AssignedPolicyId,
            tenant.PinnedVersion, effectiveVer, tenant.Status, tenant.CreatedAtUtc, tenant.UpdatedAtUtc);
    }

    public async Task<AppTenantSummaryDto> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest request, CancellationToken ct = default)
    {
        var tenant = await store.AssignTenantPolicyAsync(appId, tenantId, request, ct);
        await syncNotifier.PublishTenantPolicyAssignedAsync(appId, tenant.TenantId, tenant.AssignedPolicyId, tenant.PinnedVersion, tenant.Status, ct);
        var policy = await store.GetPolicyAsync(appId, tenant.AssignedPolicyId, ct);
        var effectiveVer = tenant.PinnedVersion ?? policy?.ActiveVersion ?? 0;
        return new AppTenantSummaryDto(
            tenant.AppId, tenant.TenantId, tenant.DisplayName, tenant.AssignedPolicyId,
            tenant.PinnedVersion, effectiveVer, tenant.Status, tenant.CreatedAtUtc, tenant.UpdatedAtUtc);
    }

    public async Task<IReadOnlyList<AppTenantSummaryDto>> ListTenantsAsync(string appId, CancellationToken ct = default)
    {
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var policies = (await store.ListPoliciesAsync(appId, ct))
            .ToDictionary(p => p.PolicyId, p => p.ActiveVersion, StringComparer.Ordinal);
        var tenants = await store.ListTenantsAsync(appId, ct);

        return tenants.Select(t => new AppTenantSummaryDto(
            t.AppId,
            t.TenantId,
            t.DisplayName,
            t.AssignedPolicyId,
            t.PinnedVersion,
            t.PinnedVersion ?? policies.GetValueOrDefault(t.AssignedPolicyId, 0),
            t.Status,
            t.CreatedAtUtc,
            t.UpdatedAtUtc)).ToList();
    }
}
