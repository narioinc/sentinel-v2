using Microsoft.Extensions.Caching.Hybrid;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Engines.Cedar.Compilation;

namespace Platform.Authz.Infrastructure.Pip;

public sealed record CachedEntityGraphSlice(
    IReadOnlyList<StoredEntity> EntitiesWithAncestors,
    IReadOnlyList<PrincipalRoleGrant> RoleGrants);

public sealed class TimeAwareEntitySliceHydrator(
    IAuthzStore store,
    HybridCache cache,
    TimeProvider timeProvider) : IPipSliceProvider
{
    private static readonly HybridCacheEntryOptions DefaultCacheOptions = new()
    {
        Expiration = TimeSpan.FromMinutes(3),
        LocalCacheExpiration = TimeSpan.FromMinutes(1)
    };

    private static readonly HydratedSnapshotDto EmptySnapshot = new(
        Principal: new HydratedEntityViewDto("", "", [], new Dictionary<string, object?>()),
        Resource: new HydratedEntityViewDto("", "", [], new Dictionary<string, object?>()),
        Context: new Dictionary<string, object?>(),
        ActiveTemporaryRoles: [],
        RecentlyExpiredRoles: []);

    public async Task<HydratedEvaluationSlice> HydrateAsync(
        string appId,
        CompiledTenantPolicyBundle bundle,
        PrincipalCheckInputDto principal,
        ResourceCheckInputDto resource,
        IReadOnlyDictionary<string, object?>? context,
        IReadOnlyList<EntityInputDto>? additionalEntities,
        CancellationToken ct = default,
        string? tenantId = null,
        bool includeDiagnostics = false)
    {
        var tenantScope = AuthzScopes.NormalizeTenantScope(tenantId);
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.pip.hydrate_slice");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.tenant_id", tenantScope);
        activity?.SetTag("sentinel.principal_type", principal.Type);
        activity?.SetTag("sentinel.resource_type", resource.Type);
        activity?.SetTag("sentinel.include_diagnostics", includeDiagnostics);

        var now = timeProvider.GetUtcNow();

        // 1. Parallelize Principal (graph + role grants concurrently) and Resource hydration
        var principalKey = $"pip:{appId}:{tenantScope}:{principal.Type}:{principal.Id}";
        var resourceKey = $"pip:{appId}:{tenantScope}:{resource.Type}:{resource.Id}";
        var principalCacheMiss = false;
        var resourceCacheMiss = false;

        var principalTask = cache.GetOrCreateAsync(
            principalKey,
            async token =>
            {
                principalCacheMiss = true;
                var graphTask = store.GetEntityWithAncestorsAsync(appId, principal.Type, principal.Id, 10, token, tenantScope);
                var grantsTask = store.GetPrincipalRoleGrantsAsync(
                    appId, principal.Type, principal.Id, now.AddMinutes(-30), token, tenantScope);
                await Task.WhenAll(graphTask, grantsTask);
                return new CachedEntityGraphSlice(graphTask.Result, grantsTask.Result);
            },
            DefaultCacheOptions,
            cancellationToken: ct).AsTask();

        var resourceTask = cache.GetOrCreateAsync(
            resourceKey,
            async token =>
            {
                resourceCacheMiss = true;
                var graph = await store.GetEntityWithAncestorsAsync(appId, resource.Type, resource.Id, 15, token, tenantScope);
                return new CachedEntityGraphSlice(graph, []);
            },
            DefaultCacheOptions,
            cancellationToken: ct).AsTask();

        await Task.WhenAll(principalTask, resourceTask);

        var principalCached = principalTask.Result;
        var resourceCached = resourceTask.Result;

        activity?.SetTag("sentinel.pip.principal_cache_hit", !principalCacheMiss);
        activity?.SetTag("sentinel.pip.resource_cache_hit", !resourceCacheMiss);
        activity?.SetTag("sentinel.pip.principal_ancestors", principalCached.EntitiesWithAncestors.Count);
        activity?.SetTag("sentinel.pip.role_grants", principalCached.RoleGrants.Count);

        // O(1) dictionary keyed by EntityUID eliminates O(N) HashSet.RemoveWhere / All() scans
        var entityMap = new Dictionary<EntityUID, Entity>(bundle.SchemaActionEntities.Count + 8);
        foreach (var actionEntity in bundle.SchemaActionEntities)
            entityMap[actionEntity.EUID] = actionEntity;

        var principalUid = bundle.QualifyEntity(principal.Type, principal.Id);
        var principalParents = new HashSet<EntityUID>();
        List<string>? activeTempRoles = includeDiagnostics ? [] : null;
        List<string>? recentlyExpiredRoles = includeDiagnostics ? [] : null;

        StoredEntity? storedPrincipal = null;

        // Ancestor entities from stored entity graph (e.g., UserGroup / Organization)
        foreach (var anc in principalCached.EntitiesWithAncestors)
        {
            if (anc.EntityType == principal.Type && anc.EntityId == principal.Id)
            {
                storedPrincipal = anc;
                foreach (var pref in anc.ParentRefs)
                {
                    var pUid = bundle.QualifyEntity(pref.Type, pref.Id);
                    principalParents.Add(pUid);
                    entityMap.TryAdd(pUid, new Entity(pUid));
                }
                continue;
            }

            var ancUid = bundle.QualifyEntity(anc.EntityType, anc.EntityId);
            var ancParents = new HashSet<EntityUID>(anc.ParentRefs.Count);
            foreach (var p in anc.ParentRefs)
            {
                var ap = bundle.QualifyEntity(p.Type, p.Id);
                ancParents.Add(ap);
                entityMap.TryAdd(ap, new Entity(ap));
            }
            var ancAttrs = CedarValueMapper.ToAttributeDictionary(
                anc.Attributes, bundle.Namespace, bundle.GetEntityShape(anc.EntityType));
            entityMap[ancUid] = new Entity(ancUid, ancAttrs, ancParents);
        }

        // ZERO-DRIFT EVALUATION-TIME FILTER for Permanent & Temporary Role Grants
        foreach (var grant in principalCached.RoleGrants)
        {
            if (grant.Status == "Revoked" || grant.ValidFromUtc > now)
                continue;

            if (grant.ExpiresAtUtc is { } exp && exp <= now)
            {
                if (includeDiagnostics)
                    recentlyExpiredRoles!.Add($"{grant.RoleId} (expired at {exp:yyyy-MM-ddTHH:mm:ssZ})");
                continue;
            }

            var roleUid = bundle.QualifyEntity("Role", grant.RoleId);
            principalParents.Add(roleUid);
            entityMap.TryAdd(roleUid, new Entity(roleUid));

            if (includeDiagnostics && grant.GrantType == "Temporary" && grant.ExpiresAtUtc is { } activeExp)
            {
                var remSecs = Math.Max(0, (int)(activeExp - now).TotalSeconds);
                activeTempRoles!.Add($"{grant.RoleId} ({remSecs}s remaining)");
            }
        }

        // Transient request-time roles
        if (principal.Roles is { Count: > 0 })
        {
            foreach (var reqRole in principal.Roles)
            {
                if (string.IsNullOrWhiteSpace(reqRole)) continue;
                var rUid = bundle.QualifyEntity("Role", reqRole.Trim());
                principalParents.Add(rUid);
                entityMap.TryAdd(rUid, new Entity(rUid));
            }
        }

        var mergedPrincipalAttrs = MergeAttributes(storedPrincipal?.Attributes, principal.Attributes);
        var cedarPrincipalAttrs = CedarValueMapper.ToAttributeDictionary(
            mergedPrincipalAttrs, bundle.Namespace, bundle.GetEntityShape(principal.Type));
        entityMap[principalUid] = new Entity(principalUid, cedarPrincipalAttrs, principalParents);

        // 2. Resource + Recursive Ancestor Containers
        StoredEntity? storedResource = null;
        var resourceUid = bundle.QualifyEntity(resource.Type, resource.Id);
        var resourceParents = new HashSet<EntityUID>();
        HashSet<string>? allResourceAncestorsForSnapshot = includeDiagnostics ? new HashSet<string>(StringComparer.Ordinal) : null;

        foreach (var anc in resourceCached.EntitiesWithAncestors)
        {
            if (anc.EntityType == resource.Type && anc.EntityId == resource.Id)
            {
                storedResource = anc;
                foreach (var pref in anc.ParentRefs)
                {
                    var pUid = bundle.QualifyEntity(pref.Type, pref.Id);
                    resourceParents.Add(pUid);
                    if (includeDiagnostics) allResourceAncestorsForSnapshot!.Add(pUid.ToString());
                    entityMap.TryAdd(pUid, new Entity(pUid));
                }
                continue;
            }

            var ancUid = bundle.QualifyEntity(anc.EntityType, anc.EntityId);
            if (includeDiagnostics) allResourceAncestorsForSnapshot!.Add(ancUid.ToString());
            var ancParents = new HashSet<EntityUID>(anc.ParentRefs.Count);
            foreach (var p in anc.ParentRefs)
            {
                var ap = bundle.QualifyEntity(p.Type, p.Id);
                ancParents.Add(ap);
                if (includeDiagnostics) allResourceAncestorsForSnapshot!.Add(ap.ToString());
                entityMap.TryAdd(ap, new Entity(ap));
            }
            var ancAttrs = CedarValueMapper.ToAttributeDictionary(
                anc.Attributes, bundle.Namespace, bundle.GetEntityShape(anc.EntityType));
            entityMap[ancUid] = new Entity(ancUid, ancAttrs, ancParents);
        }

        if (resource.Parents is { Count: > 0 })
        {
            foreach (var reqParent in resource.Parents)
            {
                var rpUid = bundle.QualifyEntity(reqParent.Type, reqParent.Id);
                resourceParents.Add(rpUid);
                if (includeDiagnostics) allResourceAncestorsForSnapshot!.Add(rpUid.ToString());
                entityMap.TryAdd(rpUid, new Entity(rpUid));
            }
        }

        var mergedResourceAttrs = MergeAttributes(storedResource?.Attributes, resource.Attributes);
        var cedarResourceAttrs = CedarValueMapper.ToAttributeDictionary(
            mergedResourceAttrs, bundle.Namespace, bundle.GetEntityShape(resource.Type));
        entityMap[resourceUid] = new Entity(resourceUid, cedarResourceAttrs, resourceParents);

        // Ensure any EntityUID attribute references (e.g. resource.owner = User::"u_1") also exist in Entities set
        foreach (var attrVal in cedarResourceAttrs.Values)
        {
            if (attrVal is EntityUID refUid)
                entityMap.TryAdd(refUid, new Entity(refUid));
        }
        foreach (var attrVal in cedarPrincipalAttrs.Values)
        {
            if (attrVal is EntityUID refUid)
                entityMap.TryAdd(refUid, new Entity(refUid));
        }

        // 3. Additional transient entities passed in the request
        if (additionalEntities is { Count: > 0 })
        {
            foreach (var extra in additionalEntities)
            {
                var eUid = bundle.QualifyEntity(extra.Type, extra.Id);
                var eParents = new HashSet<EntityUID>(extra.Parents?.Count ?? 0);
                if (extra.Parents is { Count: > 0 })
                {
                    foreach (var p in extra.Parents)
                    {
                        var ep = bundle.QualifyEntity(p.Type, p.Id);
                        eParents.Add(ep);
                        entityMap.TryAdd(ep, new Entity(ep));
                    }
                }
                var eAttrs = CedarValueMapper.ToAttributeDictionary(
                    extra.Attributes, bundle.Namespace, bundle.GetEntityShape(extra.Type));
                entityMap[eUid] = new Entity(eUid, eAttrs, eParents);
            }
        }

        var entities = new HashSet<Entity>(entityMap.Values);

        if (!includeDiagnostics)
            return new HydratedEvaluationSlice(entities, EmptySnapshot);

        var principalSource = ClassifySource(
            storedPrincipal is not null || principalCached.RoleGrants.Count > 0,
            principal.Attributes is { Count: > 0 } || principal.Roles is { Count: > 0 },
            "PIPStore");

        var resourceSource = ClassifySource(
            storedResource is not null,
            resource.Attributes is { Count: > 0 } || resource.Parents is { Count: > 0 },
            "AssetProjection");

        var normalizedContext = (context ?? new Dictionary<string, object?>())
            .ToDictionary(kv => kv.Key, kv => CedarValueMapper.NormalizeForOutput(kv.Value), StringComparer.Ordinal);

        var snapshot = new HydratedSnapshotDto(
            Principal: new HydratedEntityViewDto(
                Uid: principalUid.ToString(),
                Source: principalSource,
                Parents: principalParents.Select(p => p.ToString()).OrderBy(x => x).ToList(),
                Attributes: mergedPrincipalAttrs.ToDictionary(k => k.Key, v => CedarValueMapper.NormalizeForOutput(v.Value))),
            Resource: new HydratedEntityViewDto(
                Uid: resourceUid.ToString(),
                Source: resourceSource,
                Parents: allResourceAncestorsForSnapshot!.OrderBy(x => x).ToList(),
                Attributes: mergedResourceAttrs.ToDictionary(k => k.Key, v => CedarValueMapper.NormalizeForOutput(v.Value))),
            Context: normalizedContext,
            ActiveTemporaryRoles: activeTempRoles!,
            RecentlyExpiredRoles: recentlyExpiredRoles!);

        return new HydratedEvaluationSlice(entities, snapshot);
    }

    private static IReadOnlyDictionary<string, object?> MergeAttributes(
        IReadOnlyDictionary<string, object?>? stored,
        IReadOnlyDictionary<string, object?>? transient)
    {
        if ((stored is null || stored.Count == 0) && (transient is null || transient.Count == 0))
            return EmptyAttrs;
        if (stored is null || stored.Count == 0)
            return transient!;
        if (transient is null || transient.Count == 0)
            return stored;

        var merged = new Dictionary<string, object?>(stored.Count + transient.Count, StringComparer.Ordinal);
        foreach (var (k, v) in stored)
            merged[k] = v;
        foreach (var (k, v) in transient)
            merged[k] = v;
        return merged;
    }

    private static readonly IReadOnlyDictionary<string, object?> EmptyAttrs = new Dictionary<string, object?>(0);

    private static string ClassifySource(bool hasStored, bool hasTransient, string storeName) =>
        (hasStored, hasTransient) switch
        {
            (true, true) => $"Merged({storeName} + TransientRequestOverride)",
            (true, false) => storeName,
            (false, true) => "TransientRequestOverride",
            _ => "DefaultEmpty"
        };
}
