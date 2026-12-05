using System.Collections.Concurrent;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Infrastructure.Persistence;

public sealed class InMemoryAuthzStore(TimeProvider timeProvider) : IAuthzStore
{
    private readonly Lock _versionLock = new();
    private readonly ConcurrentDictionary<string, RegisteredApp> _apps = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string AppId, string PolicyId), AppPolicy> _policies = new();
    private readonly ConcurrentDictionary<(string AppId, string TenantId), AppTenant> _tenants = new();
    private readonly ConcurrentDictionary<(string AppId, string PolicyId, long Version), PolicyBundleVersion> _versions = new();
    private readonly ConcurrentBag<PolicyActivationRecord> _activations = [];
    private readonly ConcurrentDictionary<(string AppId, string TenantId, string Type, string Id), StoredEntity> _entities = new();
    private readonly ConcurrentDictionary<string, PrincipalRoleGrant> _grants = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string TargetAppId, string OAuthClientId), M2mClientRegistration> _m2mClients = new();
    private readonly ConcurrentDictionary<string, SecretEnvelope> _secrets = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<AuditDecisionRecord> _audits = new();
    private long _activationSeq;
    private long _revisionSeq;

    public Task InitializeAsync(CancellationToken ct = default) => Task.CompletedTask;

    public Task<RegisteredApp> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default, string? orgId = null)
    {
        var now = timeProvider.GetUtcNow();
        if (_apps.Values.Any(a => string.Equals(a.Namespace, request.Namespace, StringComparison.Ordinal) && a.AppId != request.AppId))
            throw new AuthzValidationException($"Namespace '{request.Namespace}' is already owned by another application.");

        var app = new RegisteredApp(
            AppId: request.AppId.Trim(),
            Namespace: request.Namespace.Trim(),
            DisplayName: string.IsNullOrWhiteSpace(request.DisplayName) ? request.AppId.Trim() : request.DisplayName.Trim(),
            Description: request.Description,
            EngineType: "cedar",
            ActiveVersion: 0,
            LatestVersion: 0,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            DefaultPolicyId: AuthzScopes.DefaultPolicyId,
            OrgId: AuthzScopes.NormalizeOrgId(orgId));

        if (!_apps.TryAdd(app.AppId, app))
            throw new AuthzValidationException($"Application '{app.AppId}' already exists.");

        // Auto-provision the default app-wide policy profile
        _policies[(app.AppId, AuthzScopes.DefaultPolicyId)] = new AppPolicy(
            AppId: app.AppId,
            PolicyId: AuthzScopes.DefaultPolicyId,
            DisplayName: "Default Policy",
            Description: "Default application-wide policy profile.",
            ActiveVersion: 0,
            LatestVersion: 0,
            CreatedAtUtc: now,
            UpdatedAtUtc: now);

        return Task.FromResult(app);
    }

    public Task<RegisteredApp?> GetAppAsync(string appId, CancellationToken ct = default) =>
        Task.FromResult(_apps.TryGetValue(appId, out var app) ? app : null);

    public Task<IReadOnlyList<RegisteredApp>> ListAppsAsync(CancellationToken ct = default, string? orgId = null)
    {
        IEnumerable<RegisteredApp> query = _apps.Values;
        if (!string.IsNullOrWhiteSpace(orgId))
            query = query.Where(a => string.Equals(a.OrgId, orgId.Trim(), StringComparison.Ordinal));
        return Task.FromResult<IReadOnlyList<RegisteredApp>>(query.OrderBy(a => a.AppId).ToList());
    }

    public Task<AppPolicy> CreatePolicyAsync(string appId, CreateAppPolicyRequest request, CancellationToken ct = default)
    {
        if (!_apps.ContainsKey(appId))
            throw new KeyNotFoundException($"Application '{appId}' not found.");

        var policyId = AuthzScopes.NormalizePolicyId(request.PolicyId);
        var now = timeProvider.GetUtcNow();
        var policy = new AppPolicy(
            AppId: appId,
            PolicyId: policyId,
            DisplayName: string.IsNullOrWhiteSpace(request.DisplayName) ? policyId : request.DisplayName.Trim(),
            Description: request.Description,
            ActiveVersion: 0,
            LatestVersion: 0,
            CreatedAtUtc: now,
            UpdatedAtUtc: now);

        if (!_policies.TryAdd((appId, policyId), policy))
            throw new AuthzValidationException($"Policy '{policyId}' already exists for application '{appId}'.");

        return Task.FromResult(policy);
    }

    public Task<AppPolicy?> GetPolicyAsync(string appId, string policyId, CancellationToken ct = default)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        return Task.FromResult(_policies.TryGetValue((appId, pid), out var p) ? p : null);
    }

    public Task<IReadOnlyList<AppPolicy>> ListPoliciesAsync(string appId, CancellationToken ct = default)
    {
        var list = _policies
            .Where(kv => kv.Key.AppId == appId)
            .Select(kv => kv.Value)
            .OrderBy(p => p.PolicyId == AuthzScopes.DefaultPolicyId ? 0 : 1)
            .ThenBy(p => p.PolicyId)
            .ToList();
        return Task.FromResult<IReadOnlyList<AppPolicy>>(list);
    }

    public Task<AppTenant> UpsertTenantAsync(string appId, RegisterAppTenantRequest request, CancellationToken ct = default)
    {
        if (!_apps.ContainsKey(appId))
            throw new KeyNotFoundException($"Application '{appId}' not found.");

        var tenantId = request.TenantId.Trim();
        if (string.IsNullOrWhiteSpace(tenantId) || tenantId.Equals(AuthzScopes.AppLevelTenantId, StringComparison.OrdinalIgnoreCase))
            throw new AuthzValidationException($"Invalid tenantId '{request.TenantId}'.");

        var policyId = AuthzScopes.NormalizePolicyId(request.AssignedPolicyId);
        if (!_policies.ContainsKey((appId, policyId)))
            throw new KeyNotFoundException($"Policy '{policyId}' does not exist for application '{appId}'.");

        var now = timeProvider.GetUtcNow();
        var tenant = _tenants.AddOrUpdate(
            (appId, tenantId),
            _ => new AppTenant(
                AppId: appId,
                TenantId: tenantId,
                DisplayName: string.IsNullOrWhiteSpace(request.DisplayName) ? tenantId : request.DisplayName.Trim(),
                AssignedPolicyId: policyId,
                PinnedVersion: request.PinnedVersion,
                Status: "Active",
                CreatedAtUtc: now,
                UpdatedAtUtc: now),
            (_, existing) => existing with
            {
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? existing.DisplayName : request.DisplayName.Trim(),
                AssignedPolicyId = policyId,
                PinnedVersion = request.PinnedVersion,
                UpdatedAtUtc = now
            });

        return Task.FromResult(tenant);
    }

    public Task<AppTenant?> GetTenantAsync(string appId, string tenantId, CancellationToken ct = default) =>
        Task.FromResult(_tenants.TryGetValue((appId, tenantId.Trim()), out var t) ? t : null);

    public Task<IReadOnlyList<AppTenant>> ListTenantsAsync(string appId, CancellationToken ct = default)
    {
        var list = _tenants
            .Where(kv => kv.Key.AppId == appId)
            .Select(kv => kv.Value)
            .OrderBy(t => t.TenantId)
            .ToList();
        return Task.FromResult<IReadOnlyList<AppTenant>>(list);
    }

    public Task<AppTenant> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest request, CancellationToken ct = default)
    {
        var key = (appId, tenantId.Trim());
        if (!_tenants.TryGetValue(key, out var existing))
            throw new KeyNotFoundException($"Tenant '{tenantId}' is not registered under application '{appId}'.");

        var policyId = AuthzScopes.NormalizePolicyId(request.AssignedPolicyId);
        if (!_policies.ContainsKey((appId, policyId)))
            throw new KeyNotFoundException($"Policy '{policyId}' does not exist for application '{appId}'.");

        var status = string.IsNullOrWhiteSpace(request.Status) ? existing.Status : request.Status.Trim();
        var updated = existing with
        {
            AssignedPolicyId = policyId,
            PinnedVersion = request.PinnedVersion,
            Status = status,
            UpdatedAtUtc = timeProvider.GetUtcNow()
        };
        _tenants[key] = updated;
        return Task.FromResult(updated);
    }

    public Task<PolicyBundleVersion> PublishNextVersionAsync(
        string appId,
        string schemaSource,
        string normalizedSchemaJson,
        string policiesSource,
        string? changeNotes,
        string checksumSha256,
        IReadOnlyList<string> entityTypes,
        IReadOnlyList<string> actions,
        string actor,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        lock (_versionLock)
        {
            if (!_apps.TryGetValue(appId, out var app))
                throw new KeyNotFoundException($"Application '{appId}' not found.");

            if (!_policies.TryGetValue((appId, pid), out var currentPolicy))
                throw new KeyNotFoundException($"Policy '{pid}' not found for application '{appId}'.");

            var now = timeProvider.GetUtcNow();
            var nextVersion = currentPolicy.LatestVersion + 1;

            var bundle = new PolicyBundleVersion(
                AppId: appId,
                Version: nextVersion,
                SchemaSource: schemaSource,
                NormalizedSchemaJson: normalizedSchemaJson,
                PoliciesSource: policiesSource,
                ChangeNotes: changeNotes,
                ChecksumSha256: checksumSha256,
                RegisteredEntityTypes: entityTypes,
                RegisteredActions: actions,
                CreatedBy: actor,
                CreatedAtUtc: now,
                PolicyId: pid);

            _versions[(appId, pid, nextVersion)] = bundle;
            _policies[(appId, pid)] = currentPolicy with
            {
                ActiveVersion = nextVersion,
                LatestVersion = nextVersion,
                UpdatedAtUtc = now
            };

            if (pid == app.DefaultPolicyId)
            {
                _apps[appId] = app with
                {
                    ActiveVersion = nextVersion,
                    LatestVersion = nextVersion,
                    UpdatedAtUtc = now
                };
            }

            _activations.Add(new PolicyActivationRecord(
                ActivationId: Interlocked.Increment(ref _activationSeq),
                AppId: appId,
                FromVersion: currentPolicy.ActiveVersion,
                ToVersion: nextVersion,
                ActionType: "Publish",
                Reason: string.IsNullOrWhiteSpace(changeNotes) ? "Policy bundle published" : changeNotes,
                ActedBy: actor,
                ActedAtUtc: now,
                PolicyId: pid));

            return Task.FromResult(bundle);
        }
    }

    public Task<PolicyBundleVersion?> GetPolicyVersionAsync(string appId, long version, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        return Task.FromResult(_versions.TryGetValue((appId, pid, version), out var v) ? v : null);
    }

    public Task<IReadOnlyList<PolicyBundleVersion>> ListPolicyVersionsAsync(string appId, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        var list = _versions
            .Where(kv => kv.Key.AppId == appId && kv.Key.PolicyId == pid)
            .Select(kv => kv.Value)
            .OrderByDescending(v => v.Version)
            .ToList();
        return Task.FromResult<IReadOnlyList<PolicyBundleVersion>>(list);
    }

    public Task<PolicyActivationRecord> ActivateVersionAsync(
        string appId,
        long targetVersion,
        string reason,
        string actor,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        lock (_versionLock)
        {
            if (!_apps.TryGetValue(appId, out var app))
                throw new KeyNotFoundException($"Application '{appId}' not found.");

            if (!_policies.TryGetValue((appId, pid), out var currentPolicy))
                throw new KeyNotFoundException($"Policy '{pid}' not found for application '{appId}'.");

            if (!_versions.ContainsKey((appId, pid, targetVersion)))
                throw new KeyNotFoundException($"Policy version v{targetVersion} does not exist for app '{appId}' policy '{pid}'.");

            var now = timeProvider.GetUtcNow();
            var actionType = targetVersion < currentPolicy.ActiveVersion
                ? "Rollback"
                : targetVersion > currentPolicy.ActiveVersion ? "RollForward" : "ReActivate";

            _policies[(appId, pid)] = currentPolicy with
            {
                ActiveVersion = targetVersion,
                UpdatedAtUtc = now
            };

            if (pid == app.DefaultPolicyId)
            {
                _apps[appId] = app with
                {
                    ActiveVersion = targetVersion,
                    UpdatedAtUtc = now
                };
            }

            var record = new PolicyActivationRecord(
                ActivationId: Interlocked.Increment(ref _activationSeq),
                AppId: appId,
                FromVersion: currentPolicy.ActiveVersion,
                ToVersion: targetVersion,
                ActionType: actionType,
                Reason: reason,
                ActedBy: actor,
                ActedAtUtc: now,
                PolicyId: pid);

            _activations.Add(record);
            return Task.FromResult(record);
        }
    }

    public Task<IReadOnlyList<PolicyActivationRecord>> ListActivationHistoryAsync(string appId, CancellationToken ct = default, string? policyId = null)
    {
        var list = _activations
            .Where(a => a.AppId == appId && (string.IsNullOrWhiteSpace(policyId) || a.PolicyId == policyId.Trim()))
            .OrderByDescending(a => a.ActedAtUtc)
            .ThenByDescending(a => a.ActivationId)
            .ToList();
        return Task.FromResult<IReadOnlyList<PolicyActivationRecord>>(list);
    }

    public Task<long> UpsertEntitiesAsync(string appId, IReadOnlyList<EntityInputDto> entities, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        var now = timeProvider.GetUtcNow();
        long watermark = Interlocked.Read(ref _revisionSeq);

        foreach (var e in entities)
        {
            watermark = Interlocked.Increment(ref _revisionSeq);
            _entities[(appId, scope, e.Type, e.Id)] = new StoredEntity(
                AppId: appId,
                EntityType: e.Type,
                EntityId: e.Id,
                ParentRefs: e.Parents ?? [],
                Attributes: e.Attributes ?? new Dictionary<string, object?>(),
                Revision: watermark,
                UpdatedAtUtc: now,
                TenantId: scope);
        }

        return Task.FromResult(watermark);
    }

    public Task<StoredEntity?> GetEntityAsync(string appId, string entityType, string entityId, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        if (_entities.TryGetValue((appId, scope, entityType, entityId), out var tenantEntity))
            return Task.FromResult<StoredEntity?>(tenantEntity);

        // App-level ("_app") entities are visible across all tenants under the app
        if (scope != AuthzScopes.AppLevelTenantId &&
            _entities.TryGetValue((appId, AuthzScopes.AppLevelTenantId, entityType, entityId), out var appEntity))
            return Task.FromResult<StoredEntity?>(appEntity);

        return Task.FromResult<StoredEntity?>(null);
    }

    public Task<IReadOnlyList<StoredEntity>> GetEntityWithAncestorsAsync(
        string appId,
        string entityType,
        string entityId,
        int maxDepth = 15,
        CancellationToken ct = default,
        string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        var results = new List<StoredEntity>();
        var visited = new HashSet<(string Type, string Id)>();
        var queue = new Queue<(string Type, string Id, int Depth)>();
        queue.Enqueue((entityType, entityId, 0));

        while (queue.Count > 0)
        {
            var (curType, curId, depth) = queue.Dequeue();
            if (depth > maxDepth || !visited.Add((curType, curId)))
                continue;

            // Tenant-scoped entity takes precedence; app-level ("_app") entities are visible to all tenants
            StoredEntity? stored = null;
            if (!_entities.TryGetValue((appId, scope, curType, curId), out stored) && scope != AuthzScopes.AppLevelTenantId)
                _entities.TryGetValue((appId, AuthzScopes.AppLevelTenantId, curType, curId), out stored);

            if (stored is not null)
            {
                results.Add(stored);
                foreach (var parent in stored.ParentRefs)
                    queue.Enqueue((parent.Type, parent.Id, depth + 1));
            }
        }

        return Task.FromResult<IReadOnlyList<StoredEntity>>(results);
    }

    public Task<IReadOnlyList<StoredEntity>> ListEntitiesAsync(string appId, string? entityType = null, CancellationToken ct = default, string? tenantId = null)
    {
        var list = _entities
            .Where(kv => kv.Key.AppId == appId &&
                         (entityType is null || kv.Key.Type == entityType) &&
                         (tenantId is null || kv.Key.TenantId == tenantId || kv.Key.TenantId == AuthzScopes.AppLevelTenantId))
            .Select(kv => kv.Value)
            .OrderBy(e => e.TenantId == AuthzScopes.AppLevelTenantId ? 0 : 1)
            .ThenBy(e => e.EntityType)
            .ThenBy(e => e.EntityId)
            .ToList();
        return Task.FromResult<IReadOnlyList<StoredEntity>>(list);
    }

    public Task<M2mClientRegistration> UpsertM2mClientAsync(
        string targetAppId,
        string oauthClientId,
        string principalType,
        string principalId,
        CancellationToken ct = default)
    {
        var reg = new M2mClientRegistration(targetAppId, oauthClientId, principalType, principalId, true, timeProvider.GetUtcNow());
        _m2mClients[(targetAppId, oauthClientId)] = reg;
        return Task.FromResult(reg);
    }

    public Task<M2mClientRegistration?> GetM2mClientAsync(string targetAppId, string oauthClientId, CancellationToken ct = default) =>
        Task.FromResult(_m2mClients.TryGetValue((targetAppId, oauthClientId), out var reg) && reg.Enabled ? reg : null);

    public Task<IReadOnlyList<M2mClientRegistration>> ListM2mClientsAsync(string targetAppId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<M2mClientRegistration>>(
            _m2mClients.Where(kv => kv.Key.TargetAppId == targetAppId).Select(kv => kv.Value).ToList());

    public Task<PrincipalRoleGrant> CreateRoleGrantAsync(PrincipalRoleGrant grant, CancellationToken ct = default)
    {
        var normalized = grant with { TenantId = AuthzScopes.NormalizeTenantScope(grant.TenantId) };
        _grants[normalized.GrantId] = normalized;
        return Task.FromResult(normalized);
    }

    public Task<bool> RevokeRoleGrantAsync(string appId, string grantId, CancellationToken ct = default)
    {
        if (_grants.TryGetValue(grantId, out var existing) && existing.AppId == appId)
        {
            _grants[grantId] = existing with { Status = "Revoked", UpdatedAtUtc = timeProvider.GetUtcNow() };
            return Task.FromResult(true);
        }
        return Task.FromResult(false);
    }

    public Task<IReadOnlyList<PrincipalRoleGrant>> GetPrincipalRoleGrantsAsync(
        string appId,
        string principalType,
        string principalId,
        DateTimeOffset recentExpiredCutoffUtc,
        CancellationToken ct = default,
        string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        var list = _grants.Values
            .Where(g => g.AppId == appId &&
                        g.PrincipalType == principalType &&
                        g.PrincipalId == principalId &&
                        g.Status != "Revoked" &&
                        (g.TenantId == AuthzScopes.AppLevelTenantId || g.TenantId == scope) &&
                        (g.ExpiresAtUtc is null || g.ExpiresAtUtc >= recentExpiredCutoffUtc))
            .ToList();
        return Task.FromResult<IReadOnlyList<PrincipalRoleGrant>>(list);
    }

    public Task<IReadOnlyList<PrincipalRoleGrant>> ListAppRoleGrantsAsync(string appId, CancellationToken ct = default, string? tenantId = null)
    {
        var list = _grants.Values
            .Where(g => g.AppId == appId &&
                        (tenantId is null || g.TenantId == tenantId || g.TenantId == AuthzScopes.AppLevelTenantId))
            .OrderByDescending(g => g.UpdatedAtUtc)
            .ToList();
        return Task.FromResult<IReadOnlyList<PrincipalRoleGrant>>(list);
    }

    public Task<IReadOnlyList<(string AppId, string PrincipalType, string PrincipalId, string RoleId)>> ReapExpiredTemporaryRolesAsync(
        DateTimeOffset nowUtc,
        int batchSize = 250,
        CancellationToken ct = default)
    {
        var reaped = new List<(string, string, string, string)>();
        foreach (var kv in _grants)
        {
            if (reaped.Count >= batchSize) break;
            var g = kv.Value;
            if (g.Status == "Active" && g.ExpiresAtUtc is { } exp && exp <= nowUtc)
            {
                if (_grants.TryUpdate(kv.Key, g with { Status = "Expired", UpdatedAtUtc = nowUtc }, g))
                    reaped.Add((g.AppId, g.PrincipalType, g.PrincipalId, g.RoleId));
            }
        }
        return Task.FromResult<IReadOnlyList<(string, string, string, string)>>(reaped);
    }

    public Task AppendAuditBatchAsync(IReadOnlyList<AuditDecisionRecord> records, CancellationToken ct = default)
    {
        foreach (var r in records)
        {
            _audits.Enqueue(r);
            while (_audits.Count > 10_000 && _audits.TryDequeue(out _)) { }
        }
        return Task.CompletedTask;
    }

    public Task<AppMetrics24hDto> GetAppMetrics24hAsync(string appId, DateTimeOffset sinceUtc, CancellationToken ct = default)
    {
        long total = 0, allowed = 0, denied = 0;
        foreach (var a in _audits)
        {
            if (a.AppId == appId && a.TimestampUtc >= sinceUtc)
            {
                total++;
                if (a.Allowed) allowed++;
                else denied++;
            }
        }
        return Task.FromResult(new AppMetrics24hDto(total, allowed, denied));
    }

    public Task<AuditTrailResponseDto> QueryAuditTrailAsync(
        string? appId = null,
        string? category = null,
        string? outcome = null,
        string? search = null,
        int limit = 200,
        CancellationToken ct = default,
        string? tenantId = null)
    {
        var events = new List<AuditTrailEventDto>();

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyChange", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var act in _activations)
            {
                if (!string.IsNullOrWhiteSpace(appId) && !string.Equals(act.AppId, appId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.IsNullOrWhiteSpace(tenantId))
                    continue;
                events.Add(new AuditTrailEventDto(
                    EventId: $"pol-{act.ActivationId}",
                    TimestampUtc: act.ActedAtUtc,
                    AppId: act.AppId,
                    Category: "PolicyChange",
                    EventType: act.ActionType,
                    ActorOrPrincipal: act.ActedBy,
                    Action: act.ActionType,
                    Resource: $"Policy[{act.PolicyId}] v{act.FromVersion} -> v{act.ToVersion}",
                    PolicyVersion: act.ToVersion,
                    Outcome: "Success",
                    Summary: $"{act.ActionType} [{act.PolicyId}]: v{act.FromVersion} → v{act.ToVersion} ({act.Reason})",
                    DeterminingPolicies: [],
                    DurationMs: null,
                    TenantId: null,
                    PolicyId: act.PolicyId));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyEvaluation", StringComparison.OrdinalIgnoreCase))
        {
            int idx = 0;
            foreach (var eval in _audits)
            {
                idx++;
                if (!string.IsNullOrWhiteSpace(appId) && !string.Equals(eval.AppId, appId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.IsNullOrWhiteSpace(tenantId) && !string.Equals(eval.TenantId, tenantId, StringComparison.OrdinalIgnoreCase))
                    continue;
                var tenantTag = string.IsNullOrWhiteSpace(eval.TenantId) ? "" : $" [tenant:{eval.TenantId}]";
                events.Add(new AuditTrailEventDto(
                    EventId: $"eval-{idx}-{eval.TimestampUtc.ToUnixTimeMilliseconds()}",
                    TimestampUtc: eval.TimestampUtc,
                    AppId: eval.AppId,
                    Category: "PolicyEvaluation",
                    EventType: "Evaluate",
                    ActorOrPrincipal: eval.PrincipalUid,
                    Action: eval.Action,
                    Resource: eval.ResourceUid,
                    PolicyVersion: eval.PolicyVersion,
                    Outcome: eval.Allowed ? "Allow" : "Deny",
                    Summary: $"{eval.PrincipalUid} → {eval.Action} on {eval.ResourceUid}{tenantTag} ({(eval.Allowed ? "ALLOW" : "DENY")})",
                    DeterminingPolicies: eval.DeterminingPolicies,
                    DurationMs: Math.Round(eval.DurationMs, 3),
                    TenantId: eval.TenantId,
                    PolicyId: eval.PolicyId));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("RoleGrant", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var g in _grants.Values)
            {
                if (!string.IsNullOrWhiteSpace(appId) && !string.Equals(g.AppId, appId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.IsNullOrWhiteSpace(tenantId) && !string.Equals(g.TenantId, tenantId, StringComparison.OrdinalIgnoreCase))
                    continue;
                var scopeLabel = g.TenantId == AuthzScopes.AppLevelTenantId ? "app-wide" : $"tenant:{g.TenantId}";
                events.Add(new AuditTrailEventDto(
                    EventId: $"role-{g.GrantId}",
                    TimestampUtc: g.UpdatedAtUtc,
                    AppId: g.AppId,
                    Category: "RoleGrant",
                    EventType: $"{g.GrantType}Role ({g.Status})",
                    ActorOrPrincipal: g.GrantedBy,
                    Action: $"Grant {g.RoleId}",
                    Resource: $"{g.PrincipalType}::\"{g.PrincipalId}\"",
                    PolicyVersion: null,
                    Outcome: g.Status == "Revoked" ? "Revoked" : "Success",
                    Summary: $"{g.GrantType} role '{g.RoleId}' ({scopeLabel}) for {g.PrincipalType}::{g.PrincipalId} [{g.Status}]",
                    DeterminingPolicies: [],
                    DurationMs: null,
                    TenantId: g.TenantId == AuthzScopes.AppLevelTenantId ? null : g.TenantId,
                    PolicyId: null));
            }
        }

        IEnumerable<AuditTrailEventDto> filtered = events;
        if (!string.IsNullOrWhiteSpace(outcome) && !outcome.Equals("All", StringComparison.OrdinalIgnoreCase))
            filtered = filtered.Where(e => e.Outcome.Equals(outcome, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            filtered = filtered.Where(e =>
                e.ActorOrPrincipal.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Summary.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                (e.Action?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (e.Resource?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (e.TenantId?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (e.PolicyId?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        var ordered = filtered.OrderByDescending(e => e.TimestampUtc).Take(Math.Clamp(limit, 1, 1000)).ToList();
        var evalItems = ordered.Where(e => e.Category == "PolicyEvaluation").ToList();
        var summary = new AuditTrailSummaryDto(
            TotalEvents: ordered.Count,
            PolicyChangeCount: ordered.Count(e => e.Category == "PolicyChange"),
            PolicyEvaluationCount: evalItems.Count,
            RoleGrantCount: ordered.Count(e => e.Category == "RoleGrant"),
            AllowedEvaluations: evalItems.Count(e => e.Outcome == "Allow"),
            DeniedEvaluations: evalItems.Count(e => e.Outcome == "Deny"),
            AvgEvaluationDurationMs: evalItems.Count > 0 ? Math.Round(evalItems.Average(e => e.DurationMs ?? 0), 3) : 0);

        return Task.FromResult(new AuditTrailResponseDto(summary, ordered));
    }

    public Task<(bool Healthy, double LatencyMs, string Detail)> PingAsync(CancellationToken ct = default) =>
        Task.FromResult((true, 0.01, "In-Memory store operational"));

    public Task WriteSecretAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default)
    {
        _secrets[keyPath] = envelope;
        return Task.CompletedTask;
    }

    public Task<SecretEnvelope?> ReadSecretAsync(string keyPath, CancellationToken ct = default) =>
        Task.FromResult(_secrets.TryGetValue(keyPath, out var env) ? env : null);

    public Task<bool> DeleteSecretAsync(string keyPath, CancellationToken ct = default) =>
        Task.FromResult(_secrets.TryRemove(keyPath, out _));

    public Task<IReadOnlyList<SecretEnvelope>> ListSecretsAsync(string keyPathPrefix, CancellationToken ct = default)
    {
        var list = _secrets
            .Where(kv => kv.Key.StartsWith(keyPathPrefix, StringComparison.Ordinal))
            .Select(kv => kv.Value)
            .OrderByDescending(e => e.CreatedAtUtc)
            .ToList();
        return Task.FromResult<IReadOnlyList<SecretEnvelope>>(list);
    }
}
