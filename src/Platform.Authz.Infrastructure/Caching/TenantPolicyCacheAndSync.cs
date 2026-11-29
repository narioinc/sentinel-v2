using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Engines.Cedar.Compilation;
using StackExchange.Redis;

namespace Platform.Authz.Infrastructure.Caching;

public sealed class TenantPolicyCache(
    IAuthzStore store,
    CedarBundleCompiler compiler,
    HybridCache hybridCache,
    ILogger<TenantPolicyCache> logger) : ITenantBundleProvider
{
    private readonly ConcurrentDictionary<string, long> _activeVersions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string AppId, long Version), CompiledTenantPolicyBundle> _compiledBundles = new();

    public int CompiledBundleCount => _compiledBundles.Count;

    public async Task WarmupAllActiveBundlesAsync(CancellationToken ct = default)
    {
        var apps = await store.ListAppsAsync(ct);
        foreach (var app in apps)
        {
            if (app.ActiveVersion <= 0) continue;
            try
            {
                await GetVersionBundleAsync(app.AppId, app.ActiveVersion, ct);
                _activeVersions[app.AppId] = app.ActiveVersion;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed pre-warming policy bundle for app '{AppId}' v{Version}.", app.AppId, app.ActiveVersion);
            }
        }
    }

    public async Task<CompiledTenantPolicyBundle> GetActiveBundleAsync(string appId, CancellationToken ct = default)
    {
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        if (app.ActiveVersion <= 0)
            throw new AuthzValidationException($"Application '{appId}' does not have an active policy bundle yet.");

        _activeVersions[appId] = app.ActiveVersion;
        return await GetVersionBundleAsync(appId, app.ActiveVersion, ct);
    }

    public async Task<CompiledTenantPolicyBundle> GetVersionBundleAsync(string appId, long version, CancellationToken ct = default)
    {
        if (_compiledBundles.TryGetValue((appId, version), out var cached))
            return cached;

        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var versionRow = await store.GetPolicyVersionAsync(appId, version, ct)
            ?? throw new KeyNotFoundException($"Policy version v{version} not found for application '{appId}'.");

        var compiled = compiler.Compile(
            appId: app.AppId,
            expectedNamespace: app.Namespace,
            version: versionRow.Version,
            schemaSource: versionRow.SchemaSource,
            policiesSource: versionRow.PoliciesSource,
            strictValidation: true);

        _compiledBundles[(appId, version)] = compiled;

        // Prune very old cached versions if > 10 versions are held for the same app
        var keysForApp = _compiledBundles.Keys.Where(k => k.AppId == appId).OrderByDescending(k => k.Version).Skip(10).ToList();
        foreach (var oldKey in keysForApp)
        {
            if (oldKey.Version != app.ActiveVersion)
                _compiledBundles.TryRemove(oldKey, out _);
        }

        return compiled;
    }

    public async Task HandleActiveVersionBroadcastAsync(string appId, long newActiveVersion, CancellationToken ct = default)
    {
        try
        {
            await GetVersionBundleAsync(appId, newActiveVersion, ct);
            _activeVersions[appId] = newActiveVersion;
            logger.LogInformation("Hot-swapped active policy bundle for '{AppId}' to v{Version}.", appId, newActiveVersion);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Error handling active version broadcast for '{AppId}' v{Version}.", appId, newActiveVersion);
        }
    }

    public ValueTask EvictEntitySliceAsync(string appId, string entityType, string entityId, CancellationToken ct = default) =>
        hybridCache.RemoveAsync($"pip:{appId}:{entityType}:{entityId}", ct);
}

public sealed class PolicySyncNotifier(
    TenantPolicyCache localCache,
    IConnectionMultiplexer? redis = null,
    string channelPrefix = "rbac_v3:") : IPolicySyncNotifier
{
    public string VersionChannel => $"{channelPrefix}active-version-changed";
    public string EntityEvictChannel => $"{channelPrefix}entity-evict";

    public async Task PublishActiveVersionChangedAsync(string appId, long activeVersion, CancellationToken ct = default)
    {
        await localCache.HandleActiveVersionBroadcastAsync(appId, activeVersion, ct);
        if (redis is { IsConnected: true })
        {
            await redis.GetSubscriber().PublishAsync(
                RedisChannel.Literal(VersionChannel),
                $"{appId}|{activeVersion}");
        }
    }

    public async Task PublishEntityInvalidatedAsync(string appId, string entityType, string entityId, CancellationToken ct = default)
    {
        await localCache.EvictEntitySliceAsync(appId, entityType, entityId, ct);
        if (redis is { IsConnected: true })
        {
            await redis.GetSubscriber().PublishAsync(
                RedisChannel.Literal(EntityEvictChannel),
                $"{appId}|{entityType}|{entityId}");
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
                    if (parts.Length == 2 && long.TryParse(parts[1], out var ver))
                        await cache.HandleActiveVersionBroadcastAsync(parts[0], ver, stoppingToken);
                });

                await sub.SubscribeAsync(RedisChannel.Literal(notifier.EntityEvictChannel), async (_, msg) =>
                {
                    var parts = msg.ToString().Split('|');
                    if (parts.Length == 3)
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
