using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Engines.Cedar.Compilation;
using StackExchange.Redis;

namespace Platform.Authz.Infrastructure.Caching;

public sealed class TenantPolicyCache(
    IAuthzStore store,
    CedarBundleCompiler compiler,
    HybridCache hybridCache,
    ILogger<TenantPolicyCache> logger) : ITenantBundleProvider
{
    private readonly ConcurrentDictionary<string, string> _appDefaultPolicies = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string AppId, string PolicyId), long> _activeVersions = new();
    private readonly ConcurrentDictionary<(string AppId, string PolicyId, long Version), CompiledTenantPolicyBundle> _compiledBundles = new();
    private readonly ConcurrentDictionary<(string AppId, string TenantId), AppTenant?> _tenantAssignments = new();

    public int CompiledBundleCount => _compiledBundles.Count;

    public async Task WarmupAllActiveBundlesAsync(CancellationToken ct = default)
    {
        var apps = await store.ListAppsAsync(ct);
        foreach (var app in apps)
        {
            _appDefaultPolicies[app.AppId] = app.DefaultPolicyId;
            var policies = await store.ListPoliciesAsync(app.AppId, ct);
            foreach (var pol in policies)
            {
                if (pol.ActiveVersion <= 0) continue;
                try
                {
                    await GetVersionBundleAsync(app.AppId, pol.ActiveVersion, ct, pol.PolicyId);
                    _activeVersions[(app.AppId, pol.PolicyId)] = pol.ActiveVersion;
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Failed pre-warming policy bundle for app '{AppId}' policy '{PolicyId}' v{Version}.", app.AppId, pol.PolicyId, pol.ActiveVersion);
                }
            }

            var tenants = await store.ListTenantsAsync(app.AppId, ct);
            foreach (var t in tenants)
                _tenantAssignments[(app.AppId, t.TenantId)] = t;
        }
    }

    public async Task<CompiledTenantPolicyBundle> GetActiveBundleAsync(string appId, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        // Zero-DB fast path: _activeVersions is pre-warmed at startup and hot-swapped via Redis Pub/Sub on every publish/rollback
        if (_activeVersions.TryGetValue((appId, pid), out var cachedActiveVersion) && cachedActiveVersion > 0)
            return await GetVersionBundleAsync(appId, cachedActiveVersion, ct, pid);

        var policy = await store.GetPolicyAsync(appId, pid, ct)
            ?? throw new KeyNotFoundException($"Policy '{pid}' is not registered for application '{appId}'.");

        if (policy.ActiveVersion <= 0)
            throw new AuthzValidationException($"Policy '{pid}' for application '{appId}' does not have an active version yet.");

        _activeVersions[(appId, pid)] = policy.ActiveVersion;
        return await GetVersionBundleAsync(appId, policy.ActiveVersion, ct, pid);
    }

    public async Task<CompiledTenantPolicyBundle> GetVersionBundleAsync(string appId, long version, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.cache.get_version_bundle");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", pid);
        activity?.SetTag("sentinel.policy_version", version);

        if (_compiledBundles.TryGetValue((appId, pid, version), out var cached))
        {
            activity?.SetTag("sentinel.cache_hit", true);
            return cached;
        }
        activity?.SetTag("sentinel.cache_hit", false);

        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var versionRow = await store.GetPolicyVersionAsync(appId, version, ct, pid)
            ?? throw new KeyNotFoundException($"Policy version v{version} not found for application '{appId}' policy '{pid}'.");

        var compiled = compiler.Compile(
            appId: app.AppId,
            expectedNamespace: app.Namespace,
            version: versionRow.Version,
            schemaSource: versionRow.SchemaSource,
            policiesSource: versionRow.PoliciesSource,
            strictValidation: true);

        // Stamp PolicyId on the shared compiled bundle (N:1 across all tenants assigned to this policy)
        var stamped = new CompiledTenantPolicyBundle
        {
            AppId = compiled.AppId,
            PolicyId = pid,
            Namespace = compiled.Namespace,
            Version = compiled.Version,
            SchemaSource = compiled.SchemaSource,
            NormalizedSchemaJson = compiled.NormalizedSchemaJson,
            PoliciesSource = compiled.PoliciesSource,
            Schema = compiled.Schema,
            PolicySet = compiled.PolicySet,
            IndexedPolicies = compiled.IndexedPolicies,
            InternalToDisplayPolicyIds = compiled.InternalToDisplayPolicyIds,
            ApplicableActions = compiled.ApplicableActions,
            SchemaActionEntities = compiled.SchemaActionEntities,
            EntityAttributeShapes = compiled.EntityAttributeShapes,
            ActionContextShapes = compiled.ActionContextShapes,
            RegisteredEntityTypes = compiled.RegisteredEntityTypes,
            RegisteredActions = compiled.RegisteredActions
        };

        _compiledBundles[(appId, pid, version)] = stamped;

        // Prune very old cached versions if > 10 versions are held for the same (app, policy)
        var activeVer = _activeVersions.TryGetValue((appId, pid), out var av) ? av : version;
        var keysForPolicy = _compiledBundles.Keys
            .Where(k => k.AppId == appId && k.PolicyId == pid)
            .OrderByDescending(k => k.Version)
            .Skip(10)
            .ToList();
        foreach (var oldKey in keysForPolicy)
        {
            if (oldKey.Version != activeVer)
                _compiledBundles.TryRemove(oldKey, out _);
        }

        return stamped;
    }

    public async Task<TenantBundleResolution> ResolveBundleForTenantAsync(string appId, string? tenantId, CancellationToken ct = default)
    {
        // 1. Single-policy / app-wide evaluation when tenantId is omitted
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            if (!_appDefaultPolicies.TryGetValue(appId, out var defaultPolicyId))
            {
                var app = await store.GetAppAsync(appId, ct)
                    ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");
                defaultPolicyId = app.DefaultPolicyId;
                _appDefaultPolicies[appId] = defaultPolicyId;
            }
            var defaultBundle = await GetActiveBundleAsync(appId, ct, defaultPolicyId);
            return new TenantBundleResolution(defaultBundle, defaultBundle.PolicyId, null, null);
        }

        // 2. Multi-tenant evaluation: unregistered or suspended tenants are DENIED (fail-closed)
        var tid = tenantId.Trim();
        if (!_tenantAssignments.TryGetValue((appId, tid), out var tenant) || tenant is null)
        {
            tenant = await store.GetTenantAsync(appId, tid, ct);
            if (tenant is not null)
                _tenantAssignments[(appId, tid)] = tenant;
        }

        if (tenant is null)
        {
            return new TenantBundleResolution(
                Bundle: null,
                PolicyId: "unassigned",
                TenantId: tid,
                DenialReason: $"Tenant '{tid}' is not registered under application '{appId}'. Access denied (fail-closed).");
        }

        if (!string.Equals(tenant.Status, "Active", StringComparison.OrdinalIgnoreCase))
        {
            return new TenantBundleResolution(
                Bundle: null,
                PolicyId: tenant.AssignedPolicyId,
                TenantId: tid,
                DenialReason: $"Tenant '{tid}' under application '{appId}' is '{tenant.Status}'. Access denied.");
        }

        var bundle = tenant.PinnedVersion is { } pinned
            ? await GetVersionBundleAsync(appId, pinned, ct, tenant.AssignedPolicyId)
            : await GetActiveBundleAsync(appId, ct, tenant.AssignedPolicyId);

        return new TenantBundleResolution(bundle, tenant.AssignedPolicyId, tid, null);
    }

    public async Task HandleActiveVersionBroadcastAsync(string appId, string policyId, long newActiveVersion, CancellationToken ct = default)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        try
        {
            await GetVersionBundleAsync(appId, newActiveVersion, ct, pid);
            _activeVersions[(appId, pid)] = newActiveVersion;
            logger.LogInformation("Hot-swapped active policy bundle for '{AppId}' policy '{PolicyId}' to v{Version}.", appId, pid, newActiveVersion);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Error handling active version broadcast for '{AppId}' policy '{PolicyId}' v{Version}.", appId, pid, newActiveVersion);
        }
    }

    public async Task HandleTenantPolicyAssignedBroadcastAsync(string appId, string tenantId, CancellationToken ct = default)
    {
        var tid = tenantId.Trim();
        var fresh = await store.GetTenantAsync(appId, tid, ct);
        if (fresh is not null)
            _tenantAssignments[(appId, tid)] = fresh;
        else
            _tenantAssignments.TryRemove((appId, tid), out _);
    }

    public async ValueTask EvictEntitySliceAsync(string appId, string entityType, string entityId, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await hybridCache.RemoveAsync($"pip:{appId}:{scope}:{entityType}:{entityId}", ct);

        // If an app-level ("_app") entity/role changed, also evict cached slices for known tenants of this app
        if (scope == AuthzScopes.AppLevelTenantId)
        {
            foreach (var key in _tenantAssignments.Keys.Where(k => k.AppId == appId))
                await hybridCache.RemoveAsync($"pip:{appId}:{key.TenantId}:{entityType}:{entityId}", ct);
        }
    }
}

public sealed class PolicySyncNotifier(
    TenantPolicyCache localCache,
    IConnectionMultiplexer? redis = null,
    string channelPrefix = "sentinel:") : IPolicySyncNotifier
{
    public string VersionChannel => $"{channelPrefix}active-version-changed";
    public string TenantAssignChannel => $"{channelPrefix}tenant-policy-assigned";
    public string EntityEvictChannel => $"{channelPrefix}entity-evict";

    public async Task PublishActiveVersionChangedAsync(string appId, long activeVersion, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        await localCache.HandleActiveVersionBroadcastAsync(appId, pid, activeVersion, ct);
        if (redis is { IsConnected: true })
        {
            await redis.GetSubscriber().PublishAsync(
                RedisChannel.Literal(VersionChannel),
                $"{appId}|{pid}|{activeVersion}");
        }
    }

    public async Task PublishTenantPolicyAssignedAsync(string appId, string tenantId, string policyId, long? pinnedVersion, string status, CancellationToken ct = default)
    {
        await localCache.HandleTenantPolicyAssignedBroadcastAsync(appId, tenantId, ct);
        if (redis is { IsConnected: true })
        {
            await redis.GetSubscriber().PublishAsync(
                RedisChannel.Literal(TenantAssignChannel),
                $"{appId}|{tenantId}|{policyId}|{pinnedVersion?.ToString() ?? ""}|{status}");
        }
    }

    public async Task PublishEntityInvalidatedAsync(string appId, string entityType, string entityId, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await localCache.EvictEntitySliceAsync(appId, entityType, entityId, ct, scope);
        if (redis is { IsConnected: true })
        {
            await redis.GetSubscriber().PublishAsync(
                RedisChannel.Literal(EntityEvictChannel),
                $"{appId}|{scope}|{entityType}|{entityId}");
        }
    }
}

/// <summary>
/// Subscribes to Redis Pub/Sub invalidation channels across clustered pods AND runs a 15-second
/// PostgreSQL watermark fallback loop in case of transient Redis disconnects.
/// </summary>
public sealed class ClusterPolicySyncWorker(
    TenantPolicyCache cache,
    PolicySyncNotifier notifier,
    IAuthzStore store,
    ILogger<ClusterPolicySyncWorker> logger,
    IConnectionMultiplexer? redis = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (redis is not null)
        {
            try
            {
                var sub = redis.GetSubscriber();
                await sub.SubscribeAsync(RedisChannel.Literal(notifier.VersionChannel), async (_, msg) =>
                {
                    var parts = msg.ToString().Split('|');
                    if (parts.Length == 3 && long.TryParse(parts[2], out var ver))
                        await cache.HandleActiveVersionBroadcastAsync(parts[0], parts[1], ver, stoppingToken);
                    else if (parts.Length == 2 && long.TryParse(parts[1], out var legacyVer))
                        await cache.HandleActiveVersionBroadcastAsync(parts[0], AuthzScopes.DefaultPolicyId, legacyVer, stoppingToken);
                });

                await sub.SubscribeAsync(RedisChannel.Literal(notifier.TenantAssignChannel), async (_, msg) =>
                {
                    var parts = msg.ToString().Split('|');
                    if (parts.Length >= 2)
                        await cache.HandleTenantPolicyAssignedBroadcastAsync(parts[0], parts[1], stoppingToken);
                });

                await sub.SubscribeAsync(RedisChannel.Literal(notifier.EntityEvictChannel), async (_, msg) =>
                {
                    var parts = msg.ToString().Split('|');
                    if (parts.Length == 4)
                        await cache.EvictEntitySliceAsync(parts[0], parts[2], parts[3], stoppingToken, parts[1]);
                    else if (parts.Length == 3)
                        await cache.EvictEntitySliceAsync(parts[0], parts[1], parts[2], stoppingToken);
                });
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Redis Pub/Sub subscription degraded; relying on 15s DB watermark polling.");
            }
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await cache.WarmupAllActiveBundlesAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Periodic watermark sync skipped.");
            }
        }
    }
}
