using System.Security.Cryptography;
using System.Text;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Application.Services;

public sealed class PolicyLifecycleService(
    IAuthzStore store,
    IPolicyBundleCompiler compiler,
    IPolicySyncNotifier syncNotifier,
    TimeProvider timeProvider)
{
    public async Task<AppSummaryDto> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.AppId) || string.IsNullOrWhiteSpace(request.Namespace))
            throw new AuthzValidationException("Both 'appId' and 'namespace' are required.");

        var app = await store.RegisterAppAsync(request, ct);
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

    public async Task<IReadOnlyList<AppSummaryDto>> ListAppsWithSummaryAsync(CancellationToken ct = default)
    {
        var apps = await store.ListAppsAsync(ct);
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
        CancellationToken ct = default)
    {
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
            ct: ct);

        await syncNotifier.PublishActiveVersionChangedAsync(app.AppId, saved.Version, ct);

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

    public async Task<IReadOnlyList<PolicyVersionSummaryDto>> ListVersionsAsync(string appId, CancellationToken ct = default)
    {
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var versions = await store.ListPolicyVersionsAsync(appId, ct);
        return versions
            .OrderByDescending(v => v.Version)
            .Select(v => new PolicyVersionSummaryDto(
                Version: v.Version,
                IsActive: v.Version == app.ActiveVersion,
                IsLatest: v.Version == app.LatestVersion,
                ChangeNotes: v.ChangeNotes,
                ChecksumSha256: v.ChecksumSha256,
                CreatedBy: v.CreatedBy,
                CreatedAtUtc: v.CreatedAtUtc))
            .ToList();
    }

    public async Task<PolicyVersionDetailDto> GetVersionDetailAsync(string appId, long version, CancellationToken ct = default)
    {
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var bundle = await store.GetPolicyVersionAsync(appId, version, ct)
            ?? throw new KeyNotFoundException($"Policy version v{version} not found for application '{appId}'.");

        return new PolicyVersionDetailDto(
            AppId: app.AppId,
            Namespace: app.Namespace,
            Version: bundle.Version,
            IsActive: bundle.Version == app.ActiveVersion,
            IsLatest: bundle.Version == app.LatestVersion,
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
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.Reason))
            throw new AuthzValidationException("An audit 'reason' is required when rolling back or activating a policy version.");

        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var record = await store.ActivateVersionAsync(appId, targetVersion, request.Reason.Trim(), adminActor, ct);
        await syncNotifier.PublishActiveVersionChangedAsync(appId, targetVersion, ct);

        var updatedApp = await store.GetAppAsync(appId, ct) ?? app;
        return new ActivateVersionResponse(
            AppId: appId,
            PreviousActiveVersion: record.FromVersion,
            ActiveVersion: record.ToVersion,
            LatestVersion: updatedApp.LatestVersion,
            ActionType: record.ActionType,
            ActivatedBy: record.ActedBy,
            Reason: record.Reason,
            ActivatedAtUtc: record.ActedAtUtc);
    }

    public async Task<IReadOnlyList<ActivationHistoryDto>> ListActivationHistoryAsync(string appId, CancellationToken ct = default)
    {
        var records = await store.ListActivationHistoryAsync(appId, ct);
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
                r.ActedAtUtc))
            .ToList();
    }
}
