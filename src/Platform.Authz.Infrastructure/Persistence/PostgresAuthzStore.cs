using System.Reflection;
using System.Text.Json;
using Dapper;
using Npgsql;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Infrastructure.Persistence;

public sealed class PostgresAuthzStore(
    NpgsqlDataSource rwDataSource,
    NpgsqlDataSource? roDataSource = null) : IAuthzStore
{
    private readonly NpgsqlDataSource _ro = roDataSource ?? rwDataSource;

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var asm = Assembly.GetExecutingAssembly();
        var resourceName = asm.GetManifestResourceNames()
            .First(n => n.EndsWith("001_init_schema.sql", StringComparison.Ordinal));

        using var stream = asm.GetManifestResourceStream(resourceName)!;
        using var reader = new StreamReader(stream);
        var sql = await reader.ReadToEndAsync(ct);

        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync(sql);
    }

    public async Task<RegisteredApp> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default, string? orgId = null)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var row = await conn.QuerySingleAsync<AppRow>(
            """
            INSERT INTO apps (app_id, org_id, namespace, display_name, description, default_policy_id)
            VALUES (@AppId, @OrgId, @Namespace, @DisplayName, @Description, @DefaultPolicyId)
            RETURNING app_id AS AppId, org_id AS OrgId, namespace AS Namespace, display_name AS DisplayName,
                      description AS Description, engine_type AS EngineType,
                      default_policy_id AS DefaultPolicyId,
                      active_version AS ActiveVersion, latest_version AS LatestVersion,
                      created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc;
            """,
            new
            {
                AppId = request.AppId.Trim(),
                OrgId = AuthzScopes.NormalizeOrgId(orgId),
                Namespace = request.Namespace.Trim(),
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? request.AppId.Trim() : request.DisplayName.Trim(),
                request.Description,
                DefaultPolicyId = AuthzScopes.DefaultPolicyId
            }, tx);

        await conn.ExecuteAsync(
            """
            INSERT INTO app_policies (app_id, policy_id, display_name, description)
            VALUES (@AppId, @PolicyId, 'Default Policy', 'Default application-wide policy profile.')
            ON CONFLICT (app_id, policy_id) DO NOTHING;
            """,
            new { AppId = row.AppId, PolicyId = AuthzScopes.DefaultPolicyId }, tx);

        await tx.CommitAsync(ct);
        return row.ToDomain();
    }

    public async Task<RegisteredApp?> GetAppAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<AppRow>(
            """
            SELECT app_id AS AppId, org_id AS OrgId, namespace AS Namespace, display_name AS DisplayName,
                   description AS Description, engine_type AS EngineType,
                   default_policy_id AS DefaultPolicyId,
                   active_version AS ActiveVersion, latest_version AS LatestVersion,
                   created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
            FROM apps WHERE app_id = @AppId;
            """,
            new { AppId = appId });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<RegisteredApp>> ListAppsAsync(CancellationToken ct = default, string? orgId = null)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = string.IsNullOrWhiteSpace(orgId)
            ? await conn.QueryAsync<AppRow>(
                """
                SELECT app_id AS AppId, org_id AS OrgId, namespace AS Namespace, display_name AS DisplayName,
                       description AS Description, engine_type AS EngineType,
                       default_policy_id AS DefaultPolicyId,
                       active_version AS ActiveVersion, latest_version AS LatestVersion,
                       created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
                FROM apps ORDER BY app_id;
                """)
            : await conn.QueryAsync<AppRow>(
                """
                SELECT app_id AS AppId, org_id AS OrgId, namespace AS Namespace, display_name AS DisplayName,
                       description AS Description, engine_type AS EngineType,
                       default_policy_id AS DefaultPolicyId,
                       active_version AS ActiveVersion, latest_version AS LatestVersion,
                       created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
                FROM apps WHERE org_id = @OrgId ORDER BY app_id;
                """,
                new { OrgId = orgId.Trim() });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<AppPolicy> CreatePolicyAsync(string appId, CreateAppPolicyRequest request, CancellationToken ct = default)
    {
        var pid = AuthzScopes.NormalizePolicyId(request.PolicyId);
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<PolicyRow>(
            """
            INSERT INTO app_policies (app_id, policy_id, display_name, description)
            VALUES (@AppId, @PolicyId, @DisplayName, @Description)
            RETURNING app_id AS AppId, policy_id AS PolicyId, display_name AS DisplayName,
                      description AS Description, active_version AS ActiveVersion,
                      latest_version AS LatestVersion, created_at_utc AS CreatedAtUtc,
                      updated_at_utc AS UpdatedAtUtc;
            """,
            new
            {
                AppId = appId,
                PolicyId = pid,
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? pid : request.DisplayName.Trim(),
                request.Description
            });
        return row.ToDomain();
    }

    public async Task<AppPolicy?> GetPolicyAsync(string appId, string policyId, CancellationToken ct = default)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<PolicyRow>(
            """
            SELECT app_id AS AppId, policy_id AS PolicyId, display_name AS DisplayName,
                   description AS Description, active_version AS ActiveVersion,
                   latest_version AS LatestVersion, created_at_utc AS CreatedAtUtc,
                   updated_at_utc AS UpdatedAtUtc
            FROM app_policies
            WHERE app_id = @AppId AND policy_id = @PolicyId;
            """,
            new { AppId = appId, PolicyId = pid });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<AppPolicy>> ListPoliciesAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<PolicyRow>(
            """
            SELECT app_id AS AppId, policy_id AS PolicyId, display_name AS DisplayName,
                   description AS Description, active_version AS ActiveVersion,
                   latest_version AS LatestVersion, created_at_utc AS CreatedAtUtc,
                   updated_at_utc AS UpdatedAtUtc
            FROM app_policies
            WHERE app_id = @AppId
            ORDER BY CASE WHEN policy_id = 'default' THEN 0 ELSE 1 END, policy_id;
            """,
            new { AppId = appId });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<AppTenant> UpsertTenantAsync(string appId, RegisterAppTenantRequest request, CancellationToken ct = default)
    {
        var tenantId = request.TenantId.Trim();
        if (string.IsNullOrWhiteSpace(tenantId) || tenantId.Equals(AuthzScopes.AppLevelTenantId, StringComparison.OrdinalIgnoreCase))
            throw new AuthzValidationException($"Invalid tenantId '{request.TenantId}'.");

        var pid = AuthzScopes.NormalizePolicyId(request.AssignedPolicyId);
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<TenantRow>(
            """
            INSERT INTO app_tenants (app_id, tenant_id, display_name, assigned_policy_id, pinned_version, status)
            VALUES (@AppId, @TenantId, @DisplayName, @AssignedPolicyId, @PinnedVersion, 'Active')
            ON CONFLICT (app_id, tenant_id)
            DO UPDATE SET
                display_name = EXCLUDED.display_name,
                assigned_policy_id = EXCLUDED.assigned_policy_id,
                pinned_version = EXCLUDED.pinned_version,
                updated_at_utc = now()
            RETURNING app_id AS AppId, tenant_id AS TenantId, display_name AS DisplayName,
                      assigned_policy_id AS AssignedPolicyId, pinned_version AS PinnedVersion,
                      status AS Status, created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc;
            """,
            new
            {
                AppId = appId,
                TenantId = tenantId,
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? tenantId : request.DisplayName.Trim(),
                AssignedPolicyId = pid,
                request.PinnedVersion
            });
        return row.ToDomain();
    }

    public async Task<AppTenant?> GetTenantAsync(string appId, string tenantId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<TenantRow>(
            """
            SELECT app_id AS AppId, tenant_id AS TenantId, display_name AS DisplayName,
                   assigned_policy_id AS AssignedPolicyId, pinned_version AS PinnedVersion,
                   status AS Status, created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
            FROM app_tenants
            WHERE app_id = @AppId AND tenant_id = @TenantId;
            """,
            new { AppId = appId, TenantId = tenantId.Trim() });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<AppTenant>> ListTenantsAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<TenantRow>(
            """
            SELECT app_id AS AppId, tenant_id AS TenantId, display_name AS DisplayName,
                   assigned_policy_id AS AssignedPolicyId, pinned_version AS PinnedVersion,
                   status AS Status, created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
            FROM app_tenants
            WHERE app_id = @AppId
            ORDER BY tenant_id;
            """,
            new { AppId = appId });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<AppTenant> AssignTenantPolicyAsync(string appId, string tenantId, AssignTenantPolicyRequest request, CancellationToken ct = default)
    {
        var pid = AuthzScopes.NormalizePolicyId(request.AssignedPolicyId);
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<TenantRow>(
            """
            UPDATE app_tenants
            SET assigned_policy_id = @AssignedPolicyId,
                pinned_version = @PinnedVersion,
                status = COALESCE(@Status, status),
                updated_at_utc = now()
            WHERE app_id = @AppId AND tenant_id = @TenantId
            RETURNING app_id AS AppId, tenant_id AS TenantId, display_name AS DisplayName,
                      assigned_policy_id AS AssignedPolicyId, pinned_version AS PinnedVersion,
                      status AS Status, created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc;
            """,
            new
            {
                AppId = appId,
                TenantId = tenantId.Trim(),
                AssignedPolicyId = pid,
                request.PinnedVersion,
                Status = string.IsNullOrWhiteSpace(request.Status) ? null : request.Status.Trim()
            }) ?? throw new KeyNotFoundException($"Tenant '{tenantId}' is not registered under application '{appId}'.");
        return row.ToDomain();
    }

    public async Task<PolicyBundleVersion> PublishNextVersionAsync(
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
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var state = await conn.QuerySingleOrDefaultAsync<(long LatestVersion, long ActiveVersion)>(
            "SELECT latest_version, active_version FROM app_policies WHERE app_id = @AppId AND policy_id = @PolicyId FOR UPDATE;",
            new { AppId = appId, PolicyId = pid }, tx);

        if (state == default)
        {
            var exists = await conn.ExecuteScalarAsync<int>(
                "SELECT COUNT(1) FROM app_policies WHERE app_id = @AppId AND policy_id = @PolicyId;",
                new { AppId = appId, PolicyId = pid }, tx);
            if (exists == 0)
                throw new KeyNotFoundException($"Policy '{pid}' not found for application '{appId}'.");
        }

        var nextVersion = state.LatestVersion + 1;
        var entityTypesJson = JsonSerializer.Serialize(entityTypes);
        var actionsJson = JsonSerializer.Serialize(actions);

        var createdAt = await conn.ExecuteScalarAsync<DateTime>(
            """
            INSERT INTO policy_bundle_versions
                (app_id, policy_id, version, schema_source, schema_json, policies_source, change_notes,
                 checksum_sha256, registered_entity_types, registered_actions, created_by)
            VALUES
                (@AppId, @PolicyId, @Version, @SchemaSource, @SchemaJson::jsonb, @PoliciesSource, @ChangeNotes,
                 @Checksum, @EntityTypes::jsonb, @Actions::jsonb, @Actor)
            RETURNING created_at_utc;
            """,
            new
            {
                AppId = appId,
                PolicyId = pid,
                Version = nextVersion,
                SchemaSource = schemaSource,
                SchemaJson = normalizedSchemaJson,
                PoliciesSource = policiesSource,
                ChangeNotes = changeNotes,
                Checksum = checksumSha256,
                EntityTypes = entityTypesJson,
                Actions = actionsJson,
                Actor = actor
            }, tx);

        await conn.ExecuteAsync(
            """
            UPDATE app_policies
            SET latest_version = @Version, active_version = @Version, updated_at_utc = now()
            WHERE app_id = @AppId AND policy_id = @PolicyId;

            UPDATE apps
            SET latest_version = @Version, active_version = @Version, updated_at_utc = now()
            WHERE app_id = @AppId AND default_policy_id = @PolicyId;

            INSERT INTO policy_activation_history
                (app_id, policy_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @PolicyId, @FromVersion, @Version, 'Publish', @Reason, @Actor);
            """,
            new
            {
                AppId = appId,
                PolicyId = pid,
                Version = nextVersion,
                FromVersion = state.ActiveVersion,
                Reason = string.IsNullOrWhiteSpace(changeNotes) ? "Policy bundle published" : changeNotes,
                Actor = actor
            }, tx);

        await tx.CommitAsync(ct);
        return new PolicyBundleVersion(
            appId, nextVersion, schemaSource, normalizedSchemaJson, policiesSource,
            changeNotes, checksumSha256, entityTypes, actions, actor, ToUtcOffset(createdAt), pid);
    }

    public async Task<PolicyBundleVersion?> GetPolicyVersionAsync(string appId, long version, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<VersionRow>(
            """
            SELECT app_id AS AppId, policy_id AS PolicyId, version AS Version, schema_source AS SchemaSource,
                   schema_json::text AS NormalizedSchemaJson, policies_source AS PoliciesSource,
                   change_notes AS ChangeNotes, checksum_sha256 AS ChecksumSha256,
                   registered_entity_types::text AS EntityTypesJson,
                   registered_actions::text AS ActionsJson,
                   created_by AS CreatedBy, created_at_utc AS CreatedAtUtc
            FROM policy_bundle_versions
            WHERE app_id = @AppId AND policy_id = @PolicyId AND version = @Version;
            """,
            new { AppId = appId, PolicyId = pid, Version = version });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<PolicyBundleVersion>> ListPolicyVersionsAsync(string appId, CancellationToken ct = default, string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<VersionRow>(
            """
            SELECT app_id AS AppId, policy_id AS PolicyId, version AS Version, schema_source AS SchemaSource,
                   schema_json::text AS NormalizedSchemaJson, policies_source AS PoliciesSource,
                   change_notes AS ChangeNotes, checksum_sha256 AS ChecksumSha256,
                   registered_entity_types::text AS EntityTypesJson,
                   registered_actions::text AS ActionsJson,
                   created_by AS CreatedBy, created_at_utc AS CreatedAtUtc
            FROM policy_bundle_versions
            WHERE app_id = @AppId AND policy_id = @PolicyId
            ORDER BY version DESC;
            """,
            new { AppId = appId, PolicyId = pid });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<PolicyActivationRecord> ActivateVersionAsync(
        string appId,
        long targetVersion,
        string reason,
        string actor,
        CancellationToken ct = default,
        string policyId = AuthzScopes.DefaultPolicyId)
    {
        var pid = AuthzScopes.NormalizePolicyId(policyId);
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var state = await conn.QuerySingleAsync<(long LatestVersion, long ActiveVersion)>(
            "SELECT latest_version, active_version FROM app_policies WHERE app_id = @AppId AND policy_id = @PolicyId FOR UPDATE;",
            new { AppId = appId, PolicyId = pid }, tx);

        var versionExists = await conn.ExecuteScalarAsync<int>(
            "SELECT COUNT(1) FROM policy_bundle_versions WHERE app_id = @AppId AND policy_id = @PolicyId AND version = @Version;",
            new { AppId = appId, PolicyId = pid, Version = targetVersion }, tx);

        if (versionExists == 0)
            throw new KeyNotFoundException($"Policy version v{targetVersion} does not exist for app '{appId}' policy '{pid}'.");

        var actionType = targetVersion < state.ActiveVersion
            ? "Rollback"
            : targetVersion > state.ActiveVersion ? "RollForward" : "ReActivate";

        await conn.ExecuteAsync(
            """
            UPDATE app_policies SET active_version = @TargetVersion, updated_at_utc = now()
            WHERE app_id = @AppId AND policy_id = @PolicyId;

            UPDATE apps SET active_version = @TargetVersion, updated_at_utc = now()
            WHERE app_id = @AppId AND default_policy_id = @PolicyId;
            """,
            new { AppId = appId, PolicyId = pid, TargetVersion = targetVersion }, tx);

        var row = await conn.QuerySingleAsync<ActivationRow>(
            """
            INSERT INTO policy_activation_history
                (app_id, policy_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @PolicyId, @FromVersion, @ToVersion, @ActionType, @Reason, @ActedBy)
            RETURNING activation_id AS ActivationId, app_id AS AppId, policy_id AS PolicyId,
                      from_version AS FromVersion, to_version AS ToVersion,
                      action_type AS ActionType, reason AS Reason,
                      acted_by AS ActedBy, acted_at_utc AS ActedAtUtc;
            """,
            new
            {
                AppId = appId,
                PolicyId = pid,
                FromVersion = state.ActiveVersion,
                ToVersion = targetVersion,
                ActionType = actionType,
                Reason = reason,
                ActedBy = actor
            }, tx);

        await tx.CommitAsync(ct);
        return row.ToDomain();
    }

    public async Task<IReadOnlyList<PolicyActivationRecord>> ListActivationHistoryAsync(string appId, CancellationToken ct = default, string? policyId = null)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<ActivationRow>(
            """
            SELECT activation_id AS ActivationId, app_id AS AppId, policy_id AS PolicyId,
                   from_version AS FromVersion, to_version AS ToVersion,
                   action_type AS ActionType, reason AS Reason,
                   acted_by AS ActedBy, acted_at_utc AS ActedAtUtc
            FROM policy_activation_history
            WHERE app_id = @AppId AND (@PolicyId IS NULL OR policy_id = @PolicyId)
            ORDER BY acted_at_utc DESC, activation_id DESC;
            """,
            new { AppId = appId, PolicyId = string.IsNullOrWhiteSpace(policyId) ? null : policyId.Trim() });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<long> UpsertEntitiesAsync(string appId, IReadOnlyList<EntityInputDto> entities, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        long maxRev = 0;

        foreach (var e in entities)
        {
            var parentsJson = JsonSerializer.Serialize(e.Parents ?? []);
            var attrsJson = JsonSerializer.Serialize(e.Attributes ?? new Dictionary<string, object?>());

            var rev = await conn.ExecuteScalarAsync<long>(
                """
                INSERT INTO authz_entities (app_id, tenant_id, entity_type, entity_id, parent_refs, attributes, revision, updated_at_utc)
                VALUES (@AppId, @TenantId, @Type, @Id, @Parents::jsonb, @Attrs::jsonb, 1, now())
                ON CONFLICT (app_id, tenant_id, entity_type, entity_id)
                DO UPDATE SET
                    parent_refs = EXCLUDED.parent_refs,
                    attributes = EXCLUDED.attributes,
                    revision = authz_entities.revision + 1,
                    updated_at_utc = now()
                RETURNING revision;
                """,
                new { AppId = appId, TenantId = scope, e.Type, e.Id, Parents = parentsJson, Attrs = attrsJson }, tx);

            if (rev > maxRev) maxRev = rev;
        }

        await tx.CommitAsync(ct);
        return maxRev;
    }

    public async Task<StoredEntity?> GetEntityAsync(string appId, string entityType, string entityId, CancellationToken ct = default, string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        // Tenant-scoped entity takes precedence over app-level ("_app") entity
        var row = await conn.QuerySingleOrDefaultAsync<EntityRow>(
            """
            SELECT app_id AS AppId, tenant_id AS TenantId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM authz_entities
            WHERE app_id = @AppId
              AND entity_type = @Type
              AND entity_id = @Id
              AND tenant_id IN ('_app', @TenantId)
            ORDER BY CASE WHEN tenant_id = @TenantId THEN 0 ELSE 1 END
            LIMIT 1;
            """,
            new { AppId = appId, TenantId = scope, Type = entityType, Id = entityId });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<StoredEntity>> GetEntityWithAncestorsAsync(
        string appId,
        string entityType,
        string entityId,
        int maxDepth = 15,
        CancellationToken ct = default,
        string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        // Resolves both tenant-specific and app-level ("_app") entities; tenant-specific takes precedence on collision
        var rows = await conn.QueryAsync<EntityRow>(
            """
            WITH RECURSIVE effective_entities AS (
                SELECT DISTINCT ON (entity_type, entity_id)
                       app_id, tenant_id, entity_type, entity_id, parent_refs, attributes, revision, updated_at_utc
                FROM authz_entities
                WHERE app_id = @AppId AND tenant_id IN ('_app', @TenantId)
                ORDER BY entity_type, entity_id, CASE WHEN tenant_id = @TenantId THEN 0 ELSE 1 END
            ),
            ancestors AS (
                SELECT e.app_id, e.tenant_id, e.entity_type, e.entity_id, e.parent_refs, e.attributes, e.revision, e.updated_at_utc, 0 AS depth
                FROM effective_entities e
                WHERE e.entity_type = @Type AND e.entity_id = @Id
                UNION ALL
                SELECT p.app_id, p.tenant_id, p.entity_type, p.entity_id, p.parent_refs, p.attributes, p.revision, p.updated_at_utc, a.depth + 1
                FROM effective_entities p
                JOIN ancestors a
                  ON EXISTS (
                      SELECT 1
                      FROM jsonb_array_elements(a.parent_refs) elem
                      WHERE elem->>'Type' = p.entity_type AND elem->>'Id' = p.entity_id
                  )
                WHERE a.depth < @MaxDepth
            )
            SELECT DISTINCT ON (entity_type, entity_id)
                   app_id AS AppId, tenant_id AS TenantId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM ancestors;
            """,
            new { AppId = appId, TenantId = scope, Type = entityType, Id = entityId, MaxDepth = maxDepth });

        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<StoredEntity>> ListEntitiesAsync(string appId, string? entityType = null, CancellationToken ct = default, string? tenantId = null)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<EntityRow>(
            """
            SELECT app_id AS AppId, tenant_id AS TenantId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM authz_entities
            WHERE app_id = @AppId
              AND (@Type IS NULL OR entity_type = @Type)
              AND (@TenantId IS NULL OR tenant_id IN ('_app', @TenantId))
            ORDER BY CASE WHEN tenant_id = '_app' THEN 0 ELSE 1 END, entity_type, entity_id;
            """,
            new { AppId = appId, Type = entityType, TenantId = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.Trim() });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<M2mClientRegistration> UpsertM2mClientAsync(
        string targetAppId,
        string oauthClientId,
        string principalType,
        string principalId,
        CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<M2mClientRow>(
            """
            INSERT INTO app_m2m_clients (target_app_id, oauth_client_id, principal_type, principal_id, enabled)
            VALUES (@TargetAppId, @OAuthClientId, @PrincipalType, @PrincipalId, true)
            ON CONFLICT (target_app_id, oauth_client_id)
            DO UPDATE SET principal_type = EXCLUDED.principal_type, principal_id = EXCLUDED.principal_id, enabled = true
            RETURNING target_app_id AS TargetAppId, oauth_client_id AS OAuthClientId,
                      principal_type AS PrincipalType, principal_id AS PrincipalId,
                      enabled AS Enabled, created_at_utc AS CreatedAtUtc;
            """,
            new { TargetAppId = targetAppId, OAuthClientId = oauthClientId, PrincipalType = principalType, PrincipalId = principalId });
        return row.ToDomain();
    }

    public async Task<M2mClientRegistration?> GetM2mClientAsync(string targetAppId, string oauthClientId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<M2mClientRow>(
            """
            SELECT target_app_id AS TargetAppId, oauth_client_id AS OAuthClientId,
                   principal_type AS PrincipalType, principal_id AS PrincipalId,
                   enabled AS Enabled, created_at_utc AS CreatedAtUtc
            FROM app_m2m_clients
            WHERE target_app_id = @TargetAppId AND oauth_client_id = @OAuthClientId AND enabled = true;
            """,
            new { TargetAppId = targetAppId, OAuthClientId = oauthClientId });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<M2mClientRegistration>> ListM2mClientsAsync(string targetAppId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<M2mClientRow>(
            """
            SELECT target_app_id AS TargetAppId, oauth_client_id AS OAuthClientId,
                   principal_type AS PrincipalType, principal_id AS PrincipalId,
                   enabled AS Enabled, created_at_utc AS CreatedAtUtc
            FROM app_m2m_clients WHERE target_app_id = @TargetAppId;
            """,
            new { TargetAppId = targetAppId });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<PrincipalRoleGrant> CreateRoleGrantAsync(PrincipalRoleGrant grant, CancellationToken ct = default)
    {
        var normalized = grant with { TenantId = AuthzScopes.NormalizeTenantScope(grant.TenantId) };
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync(
            """
            INSERT INTO principal_role_grants
                (grant_id, app_id, tenant_id, principal_type, principal_id, role_id, grant_type, status,
                 valid_from_utc, expires_at_utc, reason, granted_by, updated_at_utc)
            VALUES
                (@GrantId, @AppId, @TenantId, @PrincipalType, @PrincipalId, @RoleId, @GrantType, @Status,
                 @ValidFromUtc, @ExpiresAtUtc, @Reason, @GrantedBy, @UpdatedAtUtc);
            """,
            normalized);
        return normalized;
    }

    public async Task<bool> RevokeRoleGrantAsync(string appId, string grantId, CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var affected = await conn.ExecuteAsync(
            """
            UPDATE principal_role_grants
            SET status = 'Revoked', updated_at_utc = now()
            WHERE app_id = @AppId AND grant_id = @GrantId AND status = 'Active';
            """,
            new { AppId = appId, GrantId = grantId });
        return affected > 0;
    }

    public async Task<IReadOnlyList<PrincipalRoleGrant>> GetPrincipalRoleGrantsAsync(
        string appId,
        string principalType,
        string principalId,
        DateTimeOffset recentExpiredCutoffUtc,
        CancellationToken ct = default,
        string tenantId = AuthzScopes.AppLevelTenantId)
    {
        var scope = AuthzScopes.NormalizeTenantScope(tenantId);
        await using var conn = await _ro.OpenConnectionAsync(ct);
        // App-level ("_app") role grants are visible across all tenants under the app
        var rows = await conn.QueryAsync<RoleGrantRow>(
            """
            SELECT grant_id AS GrantId, app_id AS AppId, tenant_id AS TenantId,
                   principal_type AS PrincipalType, principal_id AS PrincipalId,
                   role_id AS RoleId, grant_type AS GrantType, status AS Status,
                   valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                   reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
            FROM principal_role_grants
            WHERE app_id = @AppId
              AND tenant_id IN ('_app', @TenantId)
              AND principal_type = @Type
              AND principal_id = @Id
              AND status IN ('Active', 'Expired')
              AND (expires_at_utc IS NULL OR expires_at_utc >= @Cutoff);
            """,
            new { AppId = appId, TenantId = scope, Type = principalType, Id = principalId, Cutoff = recentExpiredCutoffUtc });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<PrincipalRoleGrant>> ListAppRoleGrantsAsync(string appId, CancellationToken ct = default, string? tenantId = null)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<RoleGrantRow>(
            """
            SELECT grant_id AS GrantId, app_id AS AppId, tenant_id AS TenantId,
                   principal_type AS PrincipalType, principal_id AS PrincipalId,
                   role_id AS RoleId, grant_type AS GrantType, status AS Status,
                   valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                   reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
            FROM principal_role_grants
            WHERE app_id = @AppId
              AND (@TenantId IS NULL OR tenant_id IN ('_app', @TenantId))
            ORDER BY updated_at_utc DESC;
            """,
            new { AppId = appId, TenantId = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.Trim() });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<(string AppId, string PrincipalType, string PrincipalId, string RoleId)>> ReapExpiredTemporaryRolesAsync(
        DateTimeOffset nowUtc,
        int batchSize = 250,
        CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<(string AppId, string PrincipalType, string PrincipalId, string RoleId)>(
            """
            WITH expired AS (
                SELECT grant_id
                FROM principal_role_grants
                WHERE status = 'Active' AND expires_at_utc IS NOT NULL AND expires_at_utc <= @NowUtc
                LIMIT @BatchSize
                FOR UPDATE SKIP LOCKED
            )
            UPDATE principal_role_grants g
            SET status = 'Expired', updated_at_utc = @NowUtc
            FROM expired
            WHERE g.grant_id = expired.grant_id
            RETURNING g.app_id, g.principal_type, g.principal_id, g.role_id;
            """,
            new { NowUtc = nowUtc, BatchSize = batchSize });
        return rows.ToList();
    }

    public async Task AppendAuditBatchAsync(IReadOnlyList<AuditDecisionRecord> records, CancellationToken ct = default)
    {
        if (records.Count == 0) return;
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        foreach (var r in records)
        {
            await conn.ExecuteAsync(
                """
                INSERT INTO audit_decisions
                    (timestamp_utc, app_id, tenant_id, policy_id, policy_version, principal_uid, action_name, resource_uid, allowed, determining_policies, duration_ms)
                VALUES
                    (@TimestampUtc, @AppId, @TenantId, @PolicyId, @PolicyVersion, @PrincipalUid, @Action, @ResourceUid, @Allowed, @Policies::jsonb, @DurationMs);
                """,
                new
                {
                    r.TimestampUtc,
                    r.AppId,
                    r.TenantId,
                    PolicyId = AuthzScopes.NormalizePolicyId(r.PolicyId),
                    r.PolicyVersion,
                    r.PrincipalUid,
                    r.Action,
                    r.ResourceUid,
                    r.Allowed,
                    Policies = JsonSerializer.Serialize(r.DeterminingPolicies),
                    r.DurationMs
                }, tx);
        }

        await tx.CommitAsync(ct);
    }

    public async Task<AppMetrics24hDto> GetAppMetrics24hAsync(string appId, DateTimeOffset sinceUtc, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<(long Total, long Allowed, long Denied)>(
            """
            SELECT COUNT(*)::bigint AS Total,
                   COUNT(*) FILTER (WHERE allowed = true)::bigint AS Allowed,
                   COUNT(*) FILTER (WHERE allowed = false)::bigint AS Denied
            FROM audit_decisions
            WHERE app_id = @AppId AND timestamp_utc >= @SinceUtc;
            """,
            new { AppId = appId, SinceUtc = sinceUtc });
        return new AppMetrics24hDto(row.Total, row.Allowed, row.Denied);
    }

    public async Task<AuditTrailResponseDto> QueryAuditTrailAsync(
        string? appId = null,
        string? category = null,
        string? outcome = null,
        string? search = null,
        int limit = 200,
        CancellationToken ct = default,
        string? tenantId = null)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var events = new List<AuditTrailEventDto>();
        var clamped = Math.Clamp(limit, 1, 1000);
        var tenantFilter = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.Trim();

        if ((string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyChange", StringComparison.OrdinalIgnoreCase))
            && tenantFilter is null)
        {
            var changes = await conn.QueryAsync<ActivationRow>(
                """
                SELECT activation_id AS ActivationId, app_id AS AppId, policy_id AS PolicyId,
                       from_version AS FromVersion, to_version AS ToVersion,
                       action_type AS ActionType, reason AS Reason,
                       acted_by AS ActedBy, acted_at_utc AS ActedAtUtc
                FROM policy_activation_history
                WHERE (@AppId IS NULL OR app_id = @AppId)
                ORDER BY acted_at_utc DESC
                LIMIT @Limit;
                """,
                new { AppId = appId, Limit = clamped });

            foreach (var raw in changes)
            {
                var act = raw.ToDomain();
                events.Add(new AuditTrailEventDto(
                    $"pol-{act.ActivationId}", act.ActedAtUtc, act.AppId, "PolicyChange", act.ActionType,
                    act.ActedBy, act.ActionType, $"Policy[{act.PolicyId}] v{act.FromVersion} -> v{act.ToVersion}",
                    act.ToVersion, "Success",
                    $"{act.ActionType} [{act.PolicyId}]: v{act.FromVersion} → v{act.ToVersion} ({act.Reason})",
                    [], null, null, act.PolicyId));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyEvaluation", StringComparison.OrdinalIgnoreCase))
        {
            var evals = await conn.QueryAsync<AuditEvalRow>(
                """
                SELECT audit_id AS AuditId, timestamp_utc AS TimestampUtc, app_id AS AppId,
                       tenant_id AS TenantId, policy_id AS PolicyId,
                       policy_version AS PolicyVersion, principal_uid AS PrincipalUid,
                       action_name AS ActionName, resource_uid AS ResourceUid, allowed AS Allowed,
                       determining_policies::text AS PoliciesJson, duration_ms AS DurationMs
                FROM audit_decisions
                WHERE (@AppId IS NULL OR app_id = @AppId)
                  AND (@TenantId IS NULL OR tenant_id = @TenantId)
                ORDER BY timestamp_utc DESC
                LIMIT @Limit;
                """,
                new { AppId = appId, TenantId = tenantFilter, Limit = clamped });

            foreach (var e in evals)
            {
                var pols = JsonSerializer.Deserialize<List<string>>(e.PoliciesJson) ?? [];
                var tenantTag = string.IsNullOrWhiteSpace(e.TenantId) ? "" : $" [tenant:{e.TenantId}]";
                events.Add(new AuditTrailEventDto(
                    $"eval-{e.AuditId}", ToUtcOffset(e.TimestampUtc), e.AppId, "PolicyEvaluation", "Evaluate",
                    e.PrincipalUid, e.ActionName, e.ResourceUid, e.PolicyVersion,
                    e.Allowed ? "Allow" : "Deny",
                    $"{e.PrincipalUid} → {e.ActionName} on {e.ResourceUid}{tenantTag} ({(e.Allowed ? "ALLOW" : "DENY")})",
                    pols, Math.Round(e.DurationMs, 3), e.TenantId, e.PolicyId));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("RoleGrant", StringComparison.OrdinalIgnoreCase))
        {
            var grants = await conn.QueryAsync<RoleGrantRow>(
                """
                SELECT grant_id AS GrantId, app_id AS AppId, tenant_id AS TenantId,
                       principal_type AS PrincipalType, principal_id AS PrincipalId,
                       role_id AS RoleId, grant_type AS GrantType, status AS Status,
                       valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                       reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
                FROM principal_role_grants
                WHERE (@AppId IS NULL OR app_id = @AppId)
                  AND (@TenantId IS NULL OR tenant_id = @TenantId)
                ORDER BY updated_at_utc DESC
                LIMIT @Limit;
                """,
                new { AppId = appId, TenantId = tenantFilter, Limit = clamped });

            foreach (var raw in grants)
            {
                var g = raw.ToDomain();
                var scopeLabel = g.TenantId == AuthzScopes.AppLevelTenantId ? "app-wide" : $"tenant:{g.TenantId}";
                events.Add(new AuditTrailEventDto(
                    $"role-{g.GrantId}", g.UpdatedAtUtc, g.AppId, "RoleGrant", $"{g.GrantType}Role ({g.Status})",
                    g.GrantedBy, $"Grant {g.RoleId}", $"{g.PrincipalType}::\"{g.PrincipalId}\"",
                    null, g.Status == "Revoked" ? "Revoked" : "Success",
                    $"{g.GrantType} role '{g.RoleId}' ({scopeLabel}) for {g.PrincipalType}::{g.PrincipalId} [{g.Status}]",
                    [], null, g.TenantId == AuthzScopes.AppLevelTenantId ? null : g.TenantId, null));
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

        var ordered = filtered.OrderByDescending(e => e.TimestampUtc).Take(clamped).ToList();
        var evalItems = ordered.Where(e => e.Category == "PolicyEvaluation").ToList();
        var summary = new AuditTrailSummaryDto(
            ordered.Count,
            ordered.Count(e => e.Category == "PolicyChange"),
            evalItems.Count,
            ordered.Count(e => e.Category == "RoleGrant"),
            evalItems.Count(e => e.Outcome == "Allow"),
            evalItems.Count(e => e.Outcome == "Deny"),
            evalItems.Count > 0 ? Math.Round(evalItems.Average(e => e.DurationMs ?? 0), 3) : 0);

        return new AuditTrailResponseDto(summary, ordered);
    }

    public async Task<(bool Healthy, double LatencyMs, string Detail)> PingAsync(CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            await using var conn = await rwDataSource.OpenConnectionAsync(ct);
            await conn.ExecuteScalarAsync<int>("SELECT 1;");
            sw.Stop();
            return (true, Math.Round(sw.Elapsed.TotalMilliseconds, 2), "PostgreSQL RW/RO connection pool healthy");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), $"PostgreSQL unreachable: {ex.Message}");
        }
    }

    public async Task WriteSecretAsync(string keyPath, SecretEnvelope envelope, CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync(
            """
            INSERT INTO app_secret_envelopes
                (key_path, secret_hash, metadata_json, created_at_utc, expires_at_utc, revoked, revoked_at_utc, last_used_at_utc)
            VALUES
                (@KeyPath, @SecretHash, @MetadataJson::jsonb, @CreatedAtUtc, @ExpiresAtUtc, @Revoked, @RevokedAtUtc, @LastUsedAtUtc)
            ON CONFLICT (key_path)
            DO UPDATE SET
                secret_hash = EXCLUDED.secret_hash,
                metadata_json = EXCLUDED.metadata_json,
                expires_at_utc = EXCLUDED.expires_at_utc,
                revoked = EXCLUDED.revoked,
                revoked_at_utc = EXCLUDED.revoked_at_utc,
                last_used_at_utc = EXCLUDED.last_used_at_utc;
            """,
            new
            {
                KeyPath = keyPath,
                envelope.SecretHash,
                MetadataJson = JsonSerializer.Serialize(envelope.Metadata),
                envelope.CreatedAtUtc,
                envelope.ExpiresAtUtc,
                envelope.Revoked,
                envelope.RevokedAtUtc,
                envelope.LastUsedAtUtc
            });
    }

    public async Task<SecretEnvelope?> ReadSecretAsync(string keyPath, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<SecretEnvelopeRow>(
            """
            SELECT key_path AS KeyPath, secret_hash AS SecretHash, metadata_json::text AS MetadataJson,
                   created_at_utc AS CreatedAtUtc, expires_at_utc AS ExpiresAtUtc,
                   revoked AS Revoked, revoked_at_utc AS RevokedAtUtc, last_used_at_utc AS LastUsedAtUtc
            FROM app_secret_envelopes
            WHERE key_path = @KeyPath;
            """,
            new { KeyPath = keyPath });
        return row?.ToDomain();
    }

    public async Task<bool> DeleteSecretAsync(string keyPath, CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var affected = await conn.ExecuteAsync(
            "DELETE FROM app_secret_envelopes WHERE key_path = @KeyPath;",
            new { KeyPath = keyPath });
        return affected > 0;
    }

    public async Task<IReadOnlyList<SecretEnvelope>> ListSecretsAsync(string keyPathPrefix, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<SecretEnvelopeRow>(
            """
            SELECT key_path AS KeyPath, secret_hash AS SecretHash, metadata_json::text AS MetadataJson,
                   created_at_utc AS CreatedAtUtc, expires_at_utc AS ExpiresAtUtc,
                   revoked AS Revoked, revoked_at_utc AS RevokedAtUtc, last_used_at_utc AS LastUsedAtUtc
            FROM app_secret_envelopes
            WHERE key_path LIKE @Pattern
            ORDER BY created_at_utc DESC;
            """,
            new { Pattern = $"{keyPathPrefix}%" });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    private static DateTimeOffset ToUtcOffset(DateTime dt) =>
        new(DateTime.SpecifyKind(dt, DateTimeKind.Utc));

    private sealed class SecretEnvelopeRow
    {
        public string KeyPath { get; set; } = "";
        public string SecretHash { get; set; } = "";
        public string MetadataJson { get; set; } = "{}";
        public DateTime CreatedAtUtc { get; set; }
        public DateTime ExpiresAtUtc { get; set; }
        public bool Revoked { get; set; }
        public DateTime? RevokedAtUtc { get; set; }
        public DateTime? LastUsedAtUtc { get; set; }

        public SecretEnvelope ToDomain() => new(
            KeyPath,
            SecretHash,
            JsonSerializer.Deserialize<Dictionary<string, string>>(MetadataJson) ?? new Dictionary<string, string>(),
            ToUtcOffset(CreatedAtUtc),
            ToUtcOffset(ExpiresAtUtc),
            Revoked,
            RevokedAtUtc.HasValue ? ToUtcOffset(RevokedAtUtc.Value) : null,
            LastUsedAtUtc.HasValue ? ToUtcOffset(LastUsedAtUtc.Value) : null);
    }

    private sealed class AuditEvalRow
    {
        public long AuditId { get; set; }
        public DateTime TimestampUtc { get; set; }
        public string AppId { get; set; } = "";
        public string? TenantId { get; set; }
        public string PolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public long PolicyVersion { get; set; }
        public string PrincipalUid { get; set; } = "";
        public string ActionName { get; set; } = "";
        public string ResourceUid { get; set; } = "";
        public bool Allowed { get; set; }
        public string PoliciesJson { get; set; } = "[]";
        public double DurationMs { get; set; }
    }

    private sealed class AppRow
    {
        public string AppId { get; set; } = "";
        public string Namespace { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string? Description { get; set; }
        public string EngineType { get; set; } = "cedar";
        public string DefaultPolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public long ActiveVersion { get; set; }
        public long LatestVersion { get; set; }
        public DateTime CreatedAtUtc { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public string OrgId { get; set; } = AuthzScopes.DefaultMockOrgId;

        public RegisteredApp ToDomain() => new(AppId, Namespace, DisplayName, Description, EngineType, ActiveVersion, LatestVersion, ToUtcOffset(CreatedAtUtc), ToUtcOffset(UpdatedAtUtc), DefaultPolicyId, OrgId);
    }

    private sealed class PolicyRow
    {
        public string AppId { get; set; } = "";
        public string PolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public string DisplayName { get; set; } = "";
        public string? Description { get; set; }
        public long ActiveVersion { get; set; }
        public long LatestVersion { get; set; }
        public DateTime CreatedAtUtc { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public AppPolicy ToDomain() => new(AppId, PolicyId, DisplayName, Description, ActiveVersion, LatestVersion, ToUtcOffset(CreatedAtUtc), ToUtcOffset(UpdatedAtUtc));
    }

    private sealed class TenantRow
    {
        public string AppId { get; set; } = "";
        public string TenantId { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string AssignedPolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public long? PinnedVersion { get; set; }
        public string Status { get; set; } = "Active";
        public DateTime CreatedAtUtc { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public AppTenant ToDomain() => new(AppId, TenantId, DisplayName, AssignedPolicyId, PinnedVersion, Status, ToUtcOffset(CreatedAtUtc), ToUtcOffset(UpdatedAtUtc));
    }

    private sealed class VersionRow
    {
        public string AppId { get; set; } = "";
        public string PolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public long Version { get; set; }
        public string SchemaSource { get; set; } = "";
        public string NormalizedSchemaJson { get; set; } = "";
        public string PoliciesSource { get; set; } = "";
        public string? ChangeNotes { get; set; }
        public string ChecksumSha256 { get; set; } = "";
        public string EntityTypesJson { get; set; } = "[]";
        public string ActionsJson { get; set; } = "[]";
        public string CreatedBy { get; set; } = "";
        public DateTime CreatedAtUtc { get; set; }

        public PolicyBundleVersion ToDomain() => new(
            AppId, Version, SchemaSource, NormalizedSchemaJson, PoliciesSource, ChangeNotes, ChecksumSha256,
            JsonSerializer.Deserialize<List<string>>(EntityTypesJson) ?? [],
            JsonSerializer.Deserialize<List<string>>(ActionsJson) ?? [],
            CreatedBy, ToUtcOffset(CreatedAtUtc), PolicyId);
    }

    private sealed class EntityRow
    {
        public string AppId { get; set; } = "";
        public string TenantId { get; set; } = AuthzScopes.AppLevelTenantId;
        public string EntityType { get; set; } = "";
        public string EntityId { get; set; } = "";
        public string ParentRefsJson { get; set; } = "[]";
        public string AttributesJson { get; set; } = "{}";
        public long Revision { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public StoredEntity ToDomain() => new(
            AppId, EntityType, EntityId,
            JsonSerializer.Deserialize<List<EntityRefDto>>(ParentRefsJson) ?? [],
            JsonSerializer.Deserialize<Dictionary<string, object?>>(AttributesJson) ?? [],
            Revision, ToUtcOffset(UpdatedAtUtc), TenantId);
    }

    private sealed class ActivationRow
    {
        public long ActivationId { get; set; }
        public string AppId { get; set; } = "";
        public string PolicyId { get; set; } = AuthzScopes.DefaultPolicyId;
        public long FromVersion { get; set; }
        public long ToVersion { get; set; }
        public string ActionType { get; set; } = "";
        public string Reason { get; set; } = "";
        public string ActedBy { get; set; } = "";
        public DateTime ActedAtUtc { get; set; }

        public PolicyActivationRecord ToDomain() => new(ActivationId, AppId, FromVersion, ToVersion, ActionType, Reason, ActedBy, ToUtcOffset(ActedAtUtc), PolicyId);
    }

    private sealed class M2mClientRow
    {
        public string TargetAppId { get; set; } = "";
        public string OAuthClientId { get; set; } = "";
        public string PrincipalType { get; set; } = "";
        public string PrincipalId { get; set; } = "";
        public bool Enabled { get; set; }
        public DateTime CreatedAtUtc { get; set; }

        public M2mClientRegistration ToDomain() => new(TargetAppId, OAuthClientId, PrincipalType, PrincipalId, Enabled, ToUtcOffset(CreatedAtUtc));
    }

    private sealed class RoleGrantRow
    {
        public string GrantId { get; set; } = "";
        public string AppId { get; set; } = "";
        public string TenantId { get; set; } = AuthzScopes.AppLevelTenantId;
        public string PrincipalType { get; set; } = "";
        public string PrincipalId { get; set; } = "";
        public string RoleId { get; set; } = "";
        public string GrantType { get; set; } = "";
        public string Status { get; set; } = "";
        public DateTime ValidFromUtc { get; set; }
        public DateTime? ExpiresAtUtc { get; set; }
        public string? Reason { get; set; }
        public string GrantedBy { get; set; } = "";
        public DateTime UpdatedAtUtc { get; set; }

        public PrincipalRoleGrant ToDomain() => new(
            GrantId, AppId, PrincipalType, PrincipalId, RoleId, GrantType, Status,
            ToUtcOffset(ValidFromUtc), ExpiresAtUtc.HasValue ? ToUtcOffset(ExpiresAtUtc.Value) : null,
            Reason, GrantedBy, ToUtcOffset(UpdatedAtUtc), TenantId);
    }
}
