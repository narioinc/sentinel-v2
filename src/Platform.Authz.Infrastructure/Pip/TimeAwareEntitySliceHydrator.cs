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

    public async Task<HydratedEvaluationSlice> HydrateAsync(
        string appId,
        CompiledTenantPolicyBundle bundle,
        PrincipalCheckInputDto principal,
        ResourceCheckInputDto resource,
        IReadOnlyDictionary<string, object?>? context,
        IReadOnlyList<EntityInputDto>? additionalEntities,
        CancellationToken ct = default,
        string? tenantId = null)
    {
        var tenantScope = AuthzScopes.NormalizeTenantScope(tenantId);
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.pip.hydrate_slice");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.tenant_id", tenantScope);
        activity?.SetTag("sentinel.principal_type", principal.Type);
        activity?.SetTag("sentinel.resource_type", resource.Type);

        var now = timeProvider.GetUtcNow();
        var entities = new HashSet<Entity>(bundle.SchemaActionEntities);

        // 1. Hydrate Principal + Stored Roles (merging app-wide "_app" + tenant-specific) + ZERO-DRIFT Temporary Role Expiry Filter
        var principalKey = $"pip:{appId}:{tenantScope}:{principal.Type}:{principal.Id}";
        var principalCacheMiss = false;
        var principalCached = await cache.GetOrCreateAsync(
            principalKey,
            async token =>
            {
                principalCacheMiss = true;
                var graph = await store.GetEntityWithAncestorsAsync(appId, principal.Type, principal.Id, 10, token, tenantScope);
                var grants = await store.GetPrincipalRoleGrantsAsync(
                    appId, principal.Type, principal.Id, now.AddMinutes(-30), token, tenantScope);
                return new CachedEntityGraphSlice(graph, grants);
            },
            DefaultCacheOptions,
            cancellationToken: ct);
        activity?.SetTag("sentinel.pip.principal_cache_hit", !principalCacheMiss);
        activity?.SetTag("sentinel.pip.principal_ancestors", principalCached.EntitiesWithAncestors.Count);
        activity?.SetTag("sentinel.pip.role_grants", principalCached.RoleGrants.Count);

        var principalUid = bundle.QualifyEntity(principal.Type, principal.Id);
        var principalParents = new HashSet<EntityUID>();
        var activeTempRoles = new List<string>();
        var recentlyExpiredRoles = new List<string>();

        var storedPrincipal = principalCached.EntitiesWithAncestors
            .FirstOrDefault(e => e.EntityType == principal.Type && e.EntityId == principal.Id);

        // Ancestor entities from stored entity graph (e.g., UserGroup / Organization)
        foreach (var anc in principalCached.EntitiesWithAncestors)
        {
            if (anc.EntityType == principal.Type && anc.EntityId == principal.Id)
            {
                foreach (var pref in anc.ParentRefs)
                {
                    var pUid = bundle.QualifyEntity(pref.Type, pref.Id);
                    principalParents.Add(pUid);
                    entities.Add(new Entity(pUid));
                }
                continue;
            }

            var ancUid = bundle.QualifyEntity(anc.EntityType, anc.EntityId);
            var ancParents = new HashSet<EntityUID>(anc.ParentRefs.Select(p => bundle.QualifyEntity(p.Type, p.Id)));
            foreach (var ap in ancParents) entities.Add(new Entity(ap));
            var ancAttrs = CedarValueMapper.ToAttributeDictionary(
                anc.Attributes, bundle.Namespace, bundle.GetEntityShape(anc.EntityType));
            ReplaceOrAddEntity(entities, new Entity(ancUid, ancAttrs, ancParents));
        }

        // ZERO-DRIFT EVALUATION-TIME FILTER for Permanent & Temporary Role Grants
        foreach (var grant in principalCached.RoleGrants)
        {
            if (grant.Status == "Revoked" || grant.ValidFromUtc > now)
                continue;

            if (grant.ExpiresAtUtc is { } exp && exp <= now)
            {
                recentlyExpiredRoles.Add($"{grant.RoleId} (expired at {exp:yyyy-MM-ddTHH:mm:ssZ})");
                continue;
            }

            var roleUid = bundle.QualifyEntity("Role", grant.RoleId);
            principalParents.Add(roleUid);
            entities.Add(new Entity(roleUid));

            if (grant.GrantType == "Temporary" && grant.ExpiresAtUtc is { } activeExp)
            {
                var remSecs = Math.Max(0, (int)(activeExp - now).TotalSeconds);
                activeTempRoles.Add($"{grant.RoleId} ({remSecs}s remaining)");
            }
        }

        // Transient request-time roles
        foreach (var reqRole in principal.Roles ?? [])
        {
            if (string.IsNullOrWhiteSpace(reqRole)) continue;
            var rUid = bundle.QualifyEntity("Role", reqRole.Trim());
            principalParents.Add(rUid);
            entities.Add(new Entity(rUid));
        }

        var mergedPrincipalAttrs = MergeAttributes(storedPrincipal?.Attributes, principal.Attributes);
        var cedarPrincipalAttrs = CedarValueMapper.ToAttributeDictionary(
            mergedPrincipalAttrs, bundle.Namespace, bundle.GetEntityShape(principal.Type));
        ReplaceOrAddEntity(entities, new Entity(principalUid, cedarPrincipalAttrs, principalParents));

        // 2. Hydrate Resource + Recursive Ancestor Containers (merging app-wide "_app" + tenant-specific)
        var resourceKey = $"pip:{appId}:{tenantScope}:{resource.Type}:{resource.Id}";
        var resourceCached = await cache.GetOrCreateAsync(
            resourceKey,
            async token =>
            {
                var graph = await store.GetEntityWithAncestorsAsync(appId, resource.Type, resource.Id, 15, token, tenantScope);
                return new CachedEntityGraphSlice(graph, []);
            },
            DefaultCacheOptions,
            cancellationToken: ct);

        var storedResource = resourceCached.EntitiesWithAncestors
            .FirstOrDefault(e => e.EntityType == resource.Type && e.EntityId == resource.Id);

        var resourceUid = bundle.QualifyEntity(resource.Type, resource.Id);
        var resourceParents = new HashSet<EntityUID>();
        var allResourceAncestorsForSnapshot = new HashSet<string>(StringComparer.Ordinal);

        if (storedResource is not null)
        {
            foreach (var pref in storedResource.ParentRefs)
            {
                var pUid = bundle.QualifyEntity(pref.Type, pref.Id);
                resourceParents.Add(pUid);
                allResourceAncestorsForSnapshot.Add(pUid.ToString());
                entities.Add(new Entity(pUid));
            }
        }

        foreach (var anc in resourceCached.EntitiesWithAncestors)
        {
            if (anc.EntityType == resource.Type && anc.EntityId == resource.Id)
                continue;

            var ancUid = bundle.QualifyEntity(anc.EntityType, anc.EntityId);
            allResourceAncestorsForSnapshot.Add(ancUid.ToString());
            var ancParents = new HashSet<EntityUID>(anc.ParentRefs.Select(p => bundle.QualifyEntity(p.Type, p.Id)));
            foreach (var ap in ancParents)
            {
                allResourceAncestorsForSnapshot.Add(ap.ToString());
                entities.Add(new Entity(ap));
            }
            var ancAttrs = CedarValueMapper.ToAttributeDictionary(
                anc.Attributes, bundle.Namespace, bundle.GetEntityShape(anc.EntityType));
            ReplaceOrAddEntity(entities, new Entity(ancUid, ancAttrs, ancParents));
        }

        foreach (var reqParent in resource.Parents ?? [])
        {
            var rpUid = bundle.QualifyEntity(reqParent.Type, reqParent.Id);
            resourceParents.Add(rpUid);
            allResourceAncestorsForSnapshot.Add(rpUid.ToString());
            if (entities.All(e => !e.EUID.Equals(rpUid)))
                entities.Add(new Entity(rpUid));
        }

        var mergedResourceAttrs = MergeAttributes(storedResource?.Attributes, resource.Attributes);
        var cedarResourceAttrs = CedarValueMapper.ToAttributeDictionary(
            mergedResourceAttrs, bundle.Namespace, bundle.GetEntityShape(resource.Type));
        ReplaceOrAddEntity(entities, new Entity(resourceUid, cedarResourceAttrs, resourceParents));

        // Ensure any EntityUID attribute references (e.g. resource.owner = User::"u_1") also exist in Entities set
        foreach (var attrVal in cedarResourceAttrs.Values.Concat(cedarPrincipalAttrs.Values))
        {
            if (attrVal is EntityUID refUid && entities.All(e => !e.EUID.Equals(refUid)))
                entities.Add(new Entity(refUid));
        }

        // 3. Additional transient entities passed in the request
        foreach (var extra in additionalEntities ?? [])
        {
            var eUid = bundle.QualifyEntity(extra.Type, extra.Id);
            var eParents = new HashSet<EntityUID>((extra.Parents ?? []).Select(p => bundle.QualifyEntity(p.Type, p.Id)));
            foreach (var ep in eParents)
            {
                if (entities.All(x => !x.EUID.Equals(ep)))
                    entities.Add(new Entity(ep));
            }
            var eAttrs = CedarValueMapper.ToAttributeDictionary(
                extra.Attributes, bundle.Namespace, bundle.GetEntityShape(extra.Type));
            ReplaceOrAddEntity(entities, new Entity(eUid, eAttrs, eParents));
        }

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
                Parents: allResourceAncestorsForSnapshot.OrderBy(x => x).ToList(),
                Attributes: mergedResourceAttrs.ToDictionary(k => k.Key, v => CedarValueMapper.NormalizeForOutput(v.Value))),
            Context: normalizedContext,
            ActiveTemporaryRoles: activeTempRoles,
            RecentlyExpiredRoles: recentlyExpiredRoles);

        return new HydratedEvaluationSlice(entities, snapshot);
    }

    private static void ReplaceOrAddEntity(HashSet<Entity> set, Entity entity)
    {
        set.RemoveWhere(existing => existing.EUID.Equals(entity.EUID));
        set.Add(entity);
    }

    private static Dictionary<string, object?> MergeAttributes(
        IReadOnlyDictionary<string, object?>? stored,
        IReadOnlyDictionary<string, object?>? transient)
    {
        var merged = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (stored is not null)
        {
            foreach (var (k, v) in stored)
                merged[k] = v;
        }
        if (transient is not null)
        {
            foreach (var (k, v) in transient)
                merged[k] = v;
        }
        return merged;
    }

    private static string ClassifySource(bool hasStored, bool hasTransient, string storeName) =>
        (hasStored, hasTransient) switch
        {
            (true, true) => $"Merged({storeName} + TransientRequestOverride)",
            (true, false) => storeName,
            (false, true) => "TransientRequestOverride",
            _ => "DefaultEmpty"
        };
}
