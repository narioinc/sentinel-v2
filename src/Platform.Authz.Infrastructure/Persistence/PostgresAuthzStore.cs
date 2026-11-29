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

    public async Task<RegisteredApp> RegisterAppAsync(RegisterAppRequest request, CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<AppRow>(
            """
            INSERT INTO apps (app_id, namespace, display_name, description)
            VALUES (@AppId, @Namespace, @DisplayName, @Description)
            RETURNING app_id AS AppId, namespace AS Namespace, display_name AS DisplayName,
                      description AS Description, engine_type AS EngineType,
                      active_version AS ActiveVersion, latest_version AS LatestVersion,
                      created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc;
            """,
            new
            {
                AppId = request.AppId.Trim(),
                Namespace = request.Namespace.Trim(),
                DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? request.AppId.Trim() : request.DisplayName.Trim(),
                request.Description
            });
        return row.ToDomain();
    }

    public async Task<RegisteredApp?> GetAppAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<AppRow>(
            """
            SELECT app_id AS AppId, namespace AS Namespace, display_name AS DisplayName,
                   description AS Description, engine_type AS EngineType,
                   active_version AS ActiveVersion, latest_version AS LatestVersion,
                   created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
            FROM apps WHERE app_id = @AppId;
            """,
            new { AppId = appId });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<RegisteredApp>> ListAppsAsync(CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<AppRow>(
            """
            SELECT app_id AS AppId, namespace AS Namespace, display_name AS DisplayName,
                   description AS Description, engine_type AS EngineType,
                   active_version AS ActiveVersion, latest_version AS LatestVersion,
                   created_at_utc AS CreatedAtUtc, updated_at_utc AS UpdatedAtUtc
            FROM apps ORDER BY app_id;
            """);
        return rows.Select(r => r.ToDomain()).ToList();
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
        CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var state = await conn.QuerySingleOrDefaultAsync<(long LatestVersion, long ActiveVersion)>(
            "SELECT latest_version, active_version FROM apps WHERE app_id = @AppId FOR UPDATE;",
            new { AppId = appId }, tx)
            ;

        var nextVersion = state.LatestVersion + 1;
        var entityTypesJson = JsonSerializer.Serialize(entityTypes);
        var actionsJson = JsonSerializer.Serialize(actions);

        var createdAt = await conn.ExecuteScalarAsync<DateTime>(
            """
            INSERT INTO policy_bundle_versions
                (app_id, version, schema_source, schema_json, policies_source, change_notes,
                 checksum_sha256, registered_entity_types, registered_actions, created_by)
            VALUES
                (@AppId, @Version, @SchemaSource, @SchemaJson::jsonb, @PoliciesSource, @ChangeNotes,
                 @Checksum, @EntityTypes::jsonb, @Actions::jsonb, @Actor)
            RETURNING created_at_utc;
            """,
            new
            {
                AppId = appId,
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
            UPDATE apps
            SET latest_version = @Version, active_version = @Version, updated_at_utc = now()
            WHERE app_id = @AppId;

            INSERT INTO policy_activation_history
                (app_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @FromVersion, @Version, 'Publish', @Reason, @Actor);
            """,
            new
            {
                AppId = appId,
                Version = nextVersion,
                FromVersion = state.ActiveVersion,
                Reason = string.IsNullOrWhiteSpace(changeNotes) ? "Policy bundle published" : changeNotes,
                Actor = actor
            }, tx);

        await tx.CommitAsync(ct);
        return new PolicyBundleVersion(
            appId, nextVersion, schemaSource, normalizedSchemaJson, policiesSource,
            changeNotes, checksumSha256, entityTypes, actions, actor, ToUtcOffset(createdAt));
    }

    public async Task<PolicyBundleVersion?> GetPolicyVersionAsync(string appId, long version, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<VersionRow>(
            """
            SELECT app_id AS AppId, version AS Version, schema_source AS SchemaSource,
                   schema_json::text AS NormalizedSchemaJson, policies_source AS PoliciesSource,
                   change_notes AS ChangeNotes, checksum_sha256 AS ChecksumSha256,
                   registered_entity_types::text AS EntityTypesJson, registered_actions::text AS ActionsJson,
                   created_by AS CreatedBy, created_at_utc AS CreatedAtUtc
            FROM policy_bundle_versions
            WHERE app_id = @AppId AND version = @Version;
            """,
            new { AppId = appId, Version = version });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<PolicyBundleVersion>> ListPolicyVersionsAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<VersionRow>(
            """
            SELECT app_id AS AppId, version AS Version, schema_source AS SchemaSource,
                   schema_json::text AS NormalizedSchemaJson, policies_source AS PoliciesSource,
                   change_notes AS ChangeNotes, checksum_sha256 AS ChecksumSha256,
                   registered_entity_types::text AS EntityTypesJson, registered_actions::text AS ActionsJson,
                   created_by AS CreatedBy, created_at_utc AS CreatedAtUtc
            FROM policy_bundle_versions
            WHERE app_id = @AppId
            ORDER BY version DESC;
            """,
            new { AppId = appId });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<PolicyActivationRecord> ActivateVersionAsync(
        string appId,
        long targetVersion,
        string reason,
        string actor,
        CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var state = await conn.QuerySingleAsync<(long LatestVersion, long ActiveVersion)>(
            "SELECT latest_version, active_version FROM apps WHERE app_id = @AppId FOR UPDATE;",
            new { AppId = appId }, tx);

        var exists = await conn.ExecuteScalarAsync<bool>(
            "SELECT EXISTS(SELECT 1 FROM policy_bundle_versions WHERE app_id = @AppId AND version = @Version);",
            new { AppId = appId, Version = targetVersion }, tx);

        if (!exists)
            throw new KeyNotFoundException($"Policy version v{targetVersion} does not exist for app '{appId}'.");

        var actionType = targetVersion < state.ActiveVersion
            ? "Rollback"
            : targetVersion > state.ActiveVersion ? "RollForward" : "ReActivate";

        await conn.ExecuteAsync(
            "UPDATE apps SET active_version = @TargetVersion, updated_at_utc = now() WHERE app_id = @AppId;",
            new { AppId = appId, TargetVersion = targetVersion }, tx);

        var row = await conn.QuerySingleAsync<ActivationRow>(
            """
            INSERT INTO policy_activation_history
                (app_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @FromVersion, @ToVersion, @ActionType, @Reason, @ActedBy)
            RETURNING activation_id AS ActivationId, app_id AS AppId, from_version AS FromVersion,
                      to_version AS ToVersion, action_type AS ActionType, reason AS Reason,
                      acted_by AS ActedBy, acted_at_utc AS ActedAtUtc;
            """,
            new
            {
                AppId = appId,
                FromVersion = state.ActiveVersion,
                ToVersion = targetVersion,
                ActionType = actionType,
                Reason = reason,
                ActedBy = actor
            }, tx);

        await tx.CommitAsync(ct);
        return row.ToDomain();
    }

    public async Task<IReadOnlyList<PolicyActivationRecord>> ListActivationHistoryAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<ActivationRow>(
            """
            SELECT activation_id AS ActivationId, app_id AS AppId, from_version AS FromVersion,
                   to_version AS ToVersion, action_type AS ActionType, reason AS Reason,
                   acted_by AS ActedBy, acted_at_utc AS ActedAtUtc
            FROM policy_activation_history
            WHERE app_id = @AppId
            ORDER BY acted_at_utc DESC, activation_id DESC;
            """,
            new { AppId = appId });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<long> UpsertEntitiesAsync(string appId, IReadOnlyList<EntityInputDto> entities, CancellationToken ct = default)
    {
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        long maxRev = 0;

        foreach (var e in entities)
        {
            var rev = await conn.ExecuteScalarAsync<long>(
                """
                INSERT INTO authz_entities (app_id, entity_type, entity_id, parent_refs, attributes, revision, updated_at_utc)
                VALUES (@AppId, @Type, @Id, @Parents::jsonb, @Attrs::jsonb, 1, now())
                ON CONFLICT (app_id, entity_type, entity_id)
                DO UPDATE SET parent_refs = EXCLUDED.parent_refs,
                              attributes = EXCLUDED.attributes,
                              revision = authz_entities.revision + 1,
                              updated_at_utc = now()
                RETURNING revision;
                """,
                new
                {
                    AppId = appId,
                    e.Type,
                    e.Id,
                    Parents = JsonSerializer.Serialize(e.Parents ?? []),
                    Attrs = JsonSerializer.Serialize(e.Attributes ?? new Dictionary<string, object?>())
                }, tx);

            if (rev > maxRev) maxRev = rev;
        }

        await tx.CommitAsync(ct);
        return maxRev;
    }

    public async Task<StoredEntity?> GetEntityAsync(string appId, string entityType, string entityId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<EntityRow>(
            """
            SELECT app_id AS AppId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM authz_entities
            WHERE app_id = @AppId AND entity_type = @Type AND entity_id = @Id;
            """,
            new { AppId = appId, Type = entityType, Id = entityId });
        return row?.ToDomain();
    }

    public async Task<IReadOnlyList<StoredEntity>> GetEntityWithAncestorsAsync(
        string appId,
        string entityType,
        string entityId,
        int maxDepth = 15,
        CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<EntityRow>(
            """
            WITH RECURSIVE graph AS (
                SELECT e.app_id, e.entity_type, e.entity_id, e.parent_refs, e.attributes, e.revision, e.updated_at_utc, 0 AS depth
                FROM authz_entities e
                WHERE e.app_id = @AppId AND e.entity_type = @Type AND e.entity_id = @Id
                UNION
                SELECT p.app_id, p.entity_type, p.entity_id, p.parent_refs, p.attributes, p.revision, p.updated_at_utc, g.depth + 1
                FROM graph g
                CROSS JOIN LATERAL jsonb_to_recordset(g.parent_refs) AS ref("Type" text, "Id" text)
                JOIN authz_entities p
                  ON p.app_id = g.app_id AND p.entity_type = COALESCE(ref."Type", '') AND p.entity_id = COALESCE(ref."Id", '')
                WHERE g.depth < @MaxDepth
            )
            SELECT app_id AS AppId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM graph;
            """,
            new { AppId = appId, Type = entityType, Id = entityId, MaxDepth = maxDepth });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<StoredEntity>> ListEntitiesAsync(string appId, string? entityType = null, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<EntityRow>(
            """
            SELECT app_id AS AppId, entity_type AS EntityType, entity_id AS EntityId,
                   parent_refs::text AS ParentRefsJson, attributes::text AS AttributesJson,
                   revision AS Revision, updated_at_utc AS UpdatedAtUtc
            FROM authz_entities
            WHERE app_id = @AppId AND (@Type IS NULL OR entity_type = @Type)
            ORDER BY entity_type, entity_id;
            """,
            new { AppId = appId, Type = entityType });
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
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync(
            """
            INSERT INTO principal_role_grants
                (grant_id, app_id, principal_type, principal_id, role_id, grant_type, status,
                 valid_from_utc, expires_at_utc, reason, granted_by, updated_at_utc)
            VALUES
                (@GrantId, @AppId, @PrincipalType, @PrincipalId, @RoleId, @GrantType, @Status,
                 @ValidFromUtc, @ExpiresAtUtc, @Reason, @GrantedBy, @UpdatedAtUtc);
            """,
            grant);
        return grant;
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
        CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<RoleGrantRow>(
            """
            SELECT grant_id AS GrantId, app_id AS AppId, principal_type AS PrincipalType,
                   principal_id AS PrincipalId, role_id AS RoleId, grant_type AS GrantType,
                   status AS Status, valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                   reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
            FROM principal_role_grants
            WHERE app_id = @AppId
              AND principal_type = @Type
              AND principal_id = @Id
              AND status IN ('Active', 'Expired')
              AND (expires_at_utc IS NULL OR expires_at_utc >= @Cutoff);
            """,
            new { AppId = appId, Type = principalType, Id = principalId, Cutoff = recentExpiredCutoffUtc });
        return rows.Select(r => r.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<PrincipalRoleGrant>> ListAppRoleGrantsAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<RoleGrantRow>(
            """
            SELECT grant_id AS GrantId, app_id AS AppId, principal_type AS PrincipalType,
                   principal_id AS PrincipalId, role_id AS RoleId, grant_type AS GrantType,
                   status AS Status, valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                   reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
            FROM principal_role_grants
            WHERE app_id = @AppId
            ORDER BY updated_at_utc DESC;
            """,
            new { AppId = appId });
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
            WITH due AS (
                SELECT grant_id
                FROM principal_role_grants
                WHERE status = 'Active'
                  AND expires_at_utc IS NOT NULL
                  AND expires_at_utc <= @NowUtc
                ORDER BY expires_at_utc
                LIMIT @BatchSize
                FOR UPDATE SKIP LOCKED
            )
            UPDATE principal_role_grants g
            SET status = 'Expired', updated_at_utc = @NowUtc
            FROM due
            WHERE g.grant_id = due.grant_id
            RETURNING g.app_id, g.principal_type, g.principal_id, g.role_id;
            """,
            new { NowUtc = nowUtc, BatchSize = batchSize });
        return rows.ToList();
    }

    public async Task AppendAuditBatchAsync(IReadOnlyList<AuditDecisionRecord> records, CancellationToken ct = default)
    {
        if (records.Count == 0) return;
        await using var conn = await rwDataSource.OpenConnectionAsync(ct);
        foreach (var r in records)
        {
            await conn.ExecuteAsync(
                """
                INSERT INTO audit_decisions
                    (timestamp_utc, app_id, policy_version, principal_uid, action_name, resource_uid, allowed, determining_policies, duration_ms)
                VALUES
                    (@TimestampUtc, @AppId, @PolicyVersion, @PrincipalUid, @Action, @ResourceUid, @Allowed, @Policies::jsonb, @DurationMs);
                """,
                new
                {
                    r.TimestampUtc,
                    r.AppId,
                    r.PolicyVersion,
                    r.PrincipalUid,
                    r.Action,
                    r.ResourceUid,
                    r.Allowed,
                    Policies = JsonSerializer.Serialize(r.DeterminingPolicies),
                    r.DurationMs
                });
        }
    }

    public async Task<AppMetrics24hDto> GetAppMetrics24hAsync(string appId, DateTimeOffset sinceUtc, CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var row = await conn.QuerySingleAsync<(long Total, long Allowed, long Denied)>(
            """
            SELECT COUNT(*),
                   COUNT(*) FILTER (WHERE allowed = true),
                   COUNT(*) FILTER (WHERE allowed = false)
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
        CancellationToken ct = default)
    {
        await using var conn = await _ro.OpenConnectionAsync(ct);
        var events = new List<AuditTrailEventDto>();
        var clamped = Math.Clamp(limit, 1, 1000);

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyChange", StringComparison.OrdinalIgnoreCase))
        {
            var changes = await conn.QueryAsync<ActivationRow>(
                """
                SELECT activation_id AS ActivationId, app_id AS AppId, from_version AS FromVersion,
                       to_version AS ToVersion, action_type AS ActionType, reason AS Reason,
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
                    act.ActedBy, act.ActionType, $"PolicyBundle v{act.FromVersion} -> v{act.ToVersion}",
                    act.ToVersion, "Success",
                    $"{act.ActionType}: v{act.FromVersion} → v{act.ToVersion} ({act.Reason})",
                    [], null));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("PolicyEvaluation", StringComparison.OrdinalIgnoreCase))
        {
            var evals = await conn.QueryAsync<AuditEvalRow>(
                """
                SELECT audit_id AS AuditId, timestamp_utc AS TimestampUtc, app_id AS AppId,
                       policy_version AS PolicyVersion, principal_uid AS PrincipalUid,
                       action_name AS ActionName, resource_uid AS ResourceUid, allowed AS Allowed,
                       determining_policies::text AS PoliciesJson, duration_ms AS DurationMs
                FROM audit_decisions
                WHERE (@AppId IS NULL OR app_id = @AppId)
                ORDER BY timestamp_utc DESC
                LIMIT @Limit;
                """,
                new { AppId = appId, Limit = clamped });

            foreach (var e in evals)
            {
                var pols = JsonSerializer.Deserialize<List<string>>(e.PoliciesJson) ?? [];
                events.Add(new AuditTrailEventDto(
                    $"eval-{e.AuditId}", ToUtcOffset(e.TimestampUtc), e.AppId, "PolicyEvaluation", "Evaluate",
                    e.PrincipalUid, e.ActionName, e.ResourceUid, e.PolicyVersion,
                    e.Allowed ? "Allow" : "Deny",
                    $"{e.PrincipalUid} → {e.ActionName} on {e.ResourceUid} ({(e.Allowed ? "ALLOW" : "DENY")})",
                    pols, Math.Round(e.DurationMs, 3)));
            }
        }

        if (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase) || category.Equals("RoleGrant", StringComparison.OrdinalIgnoreCase))
        {
            var grants = await conn.QueryAsync<RoleGrantRow>(
                """
                SELECT grant_id AS GrantId, app_id AS AppId, principal_type AS PrincipalType,
                       principal_id AS PrincipalId, role_id AS RoleId, grant_type AS GrantType,
                       status AS Status, valid_from_utc AS ValidFromUtc, expires_at_utc AS ExpiresAtUtc,
                       reason AS Reason, granted_by AS GrantedBy, updated_at_utc AS UpdatedAtUtc
                FROM principal_role_grants
                WHERE (@AppId IS NULL OR app_id = @AppId)
                ORDER BY updated_at_utc DESC
                LIMIT @Limit;
                """,
                new { AppId = appId, Limit = clamped });

            foreach (var raw in grants)
            {
                var g = raw.ToDomain();
                events.Add(new AuditTrailEventDto(
                    $"role-{g.GrantId}", g.UpdatedAtUtc, g.AppId, "RoleGrant", $"{g.GrantType}Role ({g.Status})",
                    g.GrantedBy, $"Grant {g.RoleId}", $"{g.PrincipalType}::\"{g.PrincipalId}\"",
                    null, g.Status == "Revoked" ? "Revoked" : "Success",
                    $"{g.GrantType} role '{g.RoleId}' for {g.PrincipalType}::{g.PrincipalId} [{g.Status}]",
                    [], null));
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
                (e.Resource?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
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

    private static DateTimeOffset ToUtcOffset(DateTime dt) =>
        new(DateTime.SpecifyKind(dt, DateTimeKind.Utc));

    private sealed class AuditEvalRow
    {
        public long AuditId { get; set; }
        public DateTime TimestampUtc { get; set; }
        public string AppId { get; set; } = "";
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
        public string EngineType { get; set; } = "Cedar";
        public long ActiveVersion { get; set; }
        public long LatestVersion { get; set; }
        public DateTime CreatedAtUtc { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public RegisteredApp ToDomain() => new(AppId, Namespace, DisplayName, Description, EngineType, ActiveVersion, LatestVersion, ToUtcOffset(CreatedAtUtc), ToUtcOffset(UpdatedAtUtc));
    }

    private sealed class VersionRow
    {
        public string AppId { get; set; } = "";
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
            CreatedBy, ToUtcOffset(CreatedAtUtc));
    }

    private sealed class EntityRow
    {
        public string AppId { get; set; } = "";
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
            Revision, ToUtcOffset(UpdatedAtUtc));
    }

    private sealed class ActivationRow
    {
        public long ActivationId { get; set; }
        public string AppId { get; set; } = "";
        public long FromVersion { get; set; }
        public long ToVersion { get; set; }
        public string ActionType { get; set; } = "";
        public string Reason { get; set; } = "";
        public string ActedBy { get; set; } = "";
        public DateTime ActedAtUtc { get; set; }

        public PolicyActivationRecord ToDomain() => new(ActivationId, AppId, FromVersion, ToVersion, ActionType, Reason, ActedBy, ToUtcOffset(ActedAtUtc));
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
            Reason, GrantedBy, ToUtcOffset(UpdatedAtUtc));
    }
}
