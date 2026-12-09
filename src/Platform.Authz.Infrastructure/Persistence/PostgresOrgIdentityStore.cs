using Dapper;
using Npgsql;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Infrastructure.Persistence;

public sealed class PostgresOrgIdentityStore(string readWriteConnStr, string readOnlyConnStr) : IOrgIdentityStore
{
    private NpgsqlConnection OpenRw() => new(readWriteConnStr);
    private NpgsqlConnection OpenRo() => new(readOnlyConnStr);

    private static DateTimeOffset ToUtcOffset(DateTime dt) =>
        dt.Kind == DateTimeKind.Utc ? new DateTimeOffset(dt) : new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc));

    private static DateTimeOffset? ToNullableUtcOffset(DateTime? dt) =>
        dt.HasValue ? ToUtcOffset(dt.Value) : null;

    public async Task<SentinelOrganization?> GetPrimaryOrganizationAsync(CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<OrgRow>(
            "SELECT org_id, display_name, require_mfa_for_admins, created_by_user_id, created_at_utc, updated_at_utc FROM sentinel_organizations ORDER BY created_at_utc ASC LIMIT 1;");
        return row?.ToEntity();
    }

    public async Task<SentinelOrganization?> GetOrganizationAsync(string orgId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<OrgRow>(
            "SELECT org_id, display_name, require_mfa_for_admins, created_by_user_id, created_at_utc, updated_at_utc FROM sentinel_organizations WHERE org_id = @orgId;",
            new { orgId });
        return row?.ToEntity();
    }

    public async Task UpsertOrganizationAsync(SentinelOrganization org, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.ExecuteAsync("""
            INSERT INTO sentinel_organizations (org_id, display_name, require_mfa_for_admins, created_by_user_id, created_at_utc, updated_at_utc)
            VALUES (@OrgId, @DisplayName, @RequireMfaForAdmins, @CreatedByUserId, @CreatedAtUtc, @UpdatedAtUtc)
            ON CONFLICT (org_id) DO UPDATE SET
              display_name = EXCLUDED.display_name,
              require_mfa_for_admins = EXCLUDED.require_mfa_for_admins,
              updated_at_utc = EXCLUDED.updated_at_utc;
            """, org);
    }

    public async Task<SentinelUser?> GetUserByIdAsync(string userId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<UserRow>(
            "SELECT * FROM sentinel_users WHERE LOWER(user_id) = LOWER(@userId) LIMIT 1;", new { userId });
        return row?.ToEntity();
    }

    public async Task<SentinelUser?> GetUserByIdentifierAsync(string emailOrUserId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var key = emailOrUserId.Trim();
        var row = await conn.QuerySingleOrDefaultAsync<UserRow>(
            "SELECT * FROM sentinel_users WHERE LOWER(user_id) = LOWER(@key) OR LOWER(email) = LOWER(@key) LIMIT 1;", new { key });
        return row?.ToEntity();
    }

    public async Task<SentinelUser?> GetUserByExternalSubjectAsync(string providerId, string externalSubject, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<UserRow>(
            "SELECT * FROM sentinel_users WHERE LOWER(auth_provider) = LOWER(@providerId) AND external_subject = @externalSubject LIMIT 1;",
            new { providerId, externalSubject });
        return row?.ToEntity();
    }

    public async Task<IReadOnlyList<SentinelUser>> ListUsersAsync(string orgId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var rows = await conn.QueryAsync<UserRow>(
            "SELECT * FROM sentinel_users WHERE org_id = @orgId ORDER BY created_at_utc ASC;", new { orgId });
        return rows.Select(r => r.ToEntity()).ToList();
    }

    public async Task UpsertUserAsync(SentinelUser user, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.ExecuteAsync("""
            INSERT INTO sentinel_users (
              user_id, org_id, email, display_name, role, password_hash, status, auth_provider, external_subject,
              totp_enabled, totp_secret_protected, totp_pending_secret_protected, totp_recovery_hashes_json, last_totp_step,
              failed_login_attempts, lockout_until_utc, must_change_password, created_by, created_at_utc, last_login_at_utc
            ) VALUES (
              @UserId, @OrgId, @Email, @DisplayName, @Role, @PasswordHash, @Status, @AuthProvider, @ExternalSubject,
              @TotpEnabled, @TotpSecretProtected, @TotpPendingSecretProtected, @TotpRecoveryHashesJson::jsonb, @LastTotpStep,
              @FailedLoginAttempts, @LockoutUntilUtc, @MustChangePassword, @CreatedBy, @CreatedAtUtc, @LastLoginAtUtc
            )
            ON CONFLICT (user_id) DO UPDATE SET
              email = EXCLUDED.email,
              display_name = EXCLUDED.display_name,
              role = EXCLUDED.role,
              password_hash = EXCLUDED.password_hash,
              status = EXCLUDED.status,
              auth_provider = EXCLUDED.auth_provider,
              external_subject = EXCLUDED.external_subject,
              totp_enabled = EXCLUDED.totp_enabled,
              totp_secret_protected = EXCLUDED.totp_secret_protected,
              totp_pending_secret_protected = EXCLUDED.totp_pending_secret_protected,
              totp_recovery_hashes_json = EXCLUDED.totp_recovery_hashes_json,
              last_totp_step = EXCLUDED.last_totp_step,
              failed_login_attempts = EXCLUDED.failed_login_attempts,
              lockout_until_utc = EXCLUDED.lockout_until_utc,
              must_change_password = EXCLUDED.must_change_password,
              last_login_at_utc = EXCLUDED.last_login_at_utc;
            """, user);
    }

    public async Task<IReadOnlyList<string>> GetUserAppIdsAsync(string userId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var ids = await conn.QueryAsync<string>("SELECT app_id FROM sentinel_user_app_scopes WHERE user_id = @userId ORDER BY app_id;", new { userId });
        return ids.ToList();
    }

    public async Task SetUserAppIdsAsync(string userId, IReadOnlyList<string> appIds, string assignedBy, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.OpenAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await conn.ExecuteAsync("DELETE FROM sentinel_user_app_scopes WHERE user_id = @userId;", new { userId }, tx);
        foreach (var appId in appIds.Distinct(StringComparer.Ordinal))
        {
            await conn.ExecuteAsync(
                "INSERT INTO sentinel_user_app_scopes (user_id, app_id, assigned_by, assigned_at_utc) VALUES (@userId, @appId, @assignedBy, NOW());",
                new { userId, appId, assignedBy }, tx);
        }
        await tx.CommitAsync(ct);
    }

    public async Task<IReadOnlyList<string>> GetUserAccessPolicyIdsAsync(string userId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var ids = await conn.QueryAsync<string>("SELECT access_policy_id FROM sentinel_user_access_policies WHERE user_id = @userId ORDER BY access_policy_id;", new { userId });
        return ids.ToList();
    }

    public async Task SetUserAccessPolicyIdsAsync(string userId, IReadOnlyList<string> accessPolicyIds, string assignedBy, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.OpenAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await conn.ExecuteAsync("DELETE FROM sentinel_user_access_policies WHERE user_id = @userId;", new { userId }, tx);
        foreach (var pid in accessPolicyIds.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            await conn.ExecuteAsync(
                "INSERT INTO sentinel_user_access_policies (user_id, access_policy_id, assigned_by, assigned_at_utc) VALUES (@userId, @pid, @assignedBy, NOW());",
                new { userId, pid, assignedBy }, tx);
        }
        await tx.CommitAsync(ct);
    }

    public async Task<int> CountUsersWithAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        return await conn.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM sentinel_user_access_policies WHERE access_policy_id = @accessPolicyId;", new { accessPolicyId });
    }

    public async Task<SentinelAccessPolicyRecord?> GetAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<AccessPolicyRow>(
            "SELECT * FROM sentinel_access_policies WHERE access_policy_id = @accessPolicyId;", new { accessPolicyId });
        return row?.ToEntity();
    }

    public async Task<IReadOnlyList<SentinelAccessPolicyRecord>> ListAccessPoliciesAsync(string orgId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var rows = await conn.QueryAsync<AccessPolicyRow>(
            "SELECT * FROM sentinel_access_policies WHERE org_id = @orgId ORDER BY is_system_default DESC, display_name ASC;", new { orgId });
        return rows.Select(r => r.ToEntity()).ToList();
    }

    public async Task UpsertAccessPolicyAsync(SentinelAccessPolicyRecord policy, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.ExecuteAsync("""
            INSERT INTO sentinel_access_policies (access_policy_id, org_id, display_name, description, policy_json, is_system_default, created_by, created_at_utc, updated_at_utc)
            VALUES (@AccessPolicyId, @OrgId, @DisplayName, @Description, @PolicyJson::jsonb, @IsSystemDefault, @CreatedBy, @CreatedAtUtc, @UpdatedAtUtc)
            ON CONFLICT (access_policy_id) DO UPDATE SET
              display_name = EXCLUDED.display_name,
              description = EXCLUDED.description,
              policy_json = EXCLUDED.policy_json,
              updated_at_utc = EXCLUDED.updated_at_utc;
            """, policy);
    }

    public async Task<bool> DeleteAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        return (await conn.ExecuteAsync("DELETE FROM sentinel_access_policies WHERE access_policy_id = @accessPolicyId;", new { accessPolicyId })) > 0;
    }

    public async Task<SentinelOidcProviderRecord?> GetOidcProviderAsync(string providerId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<OidcProviderRow>(
            "SELECT * FROM sentinel_oidc_providers WHERE provider_id = @providerId;", new { providerId });
        return row?.ToEntity();
    }

    public async Task<IReadOnlyList<SentinelOidcProviderRecord>> ListOidcProvidersAsync(string orgId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var rows = await conn.QueryAsync<OidcProviderRow>(
            "SELECT * FROM sentinel_oidc_providers WHERE org_id = @orgId ORDER BY display_name ASC;", new { orgId });
        return rows.Select(r => r.ToEntity()).ToList();
    }

    public async Task UpsertOidcProviderAsync(SentinelOidcProviderRecord provider, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.ExecuteAsync("""
            INSERT INTO sentinel_oidc_providers (
              provider_id, org_id, display_name, provider_type, issuer_url, client_id, client_secret_protected,
              scopes, enabled, auto_provision_users, default_app_ids_json, default_access_policy_ids_json,
              group_claim_name, group_mappings_json, created_at_utc, updated_at_utc
            ) VALUES (
              @ProviderId, @OrgId, @DisplayName, @ProviderType, @IssuerUrl, @ClientId, @ClientSecretProtected,
              @Scopes, @Enabled, @AutoProvisionUsers, @DefaultAppIdsJson::jsonb, @DefaultAccessPolicyIdsJson::jsonb,
              @GroupClaimName, @GroupMappingsJson::jsonb, @CreatedAtUtc, @UpdatedAtUtc
            )
            ON CONFLICT (provider_id) DO UPDATE SET
              display_name = EXCLUDED.display_name,
              provider_type = EXCLUDED.provider_type,
              issuer_url = EXCLUDED.issuer_url,
              client_id = EXCLUDED.client_id,
              client_secret_protected = COALESCE(EXCLUDED.client_secret_protected, sentinel_oidc_providers.client_secret_protected),
              scopes = EXCLUDED.scopes,
              enabled = EXCLUDED.enabled,
              auto_provision_users = EXCLUDED.auto_provision_users,
              default_app_ids_json = EXCLUDED.default_app_ids_json,
              default_access_policy_ids_json = EXCLUDED.default_access_policy_ids_json,
              group_claim_name = EXCLUDED.group_claim_name,
              group_mappings_json = EXCLUDED.group_mappings_json,
              updated_at_utc = EXCLUDED.updated_at_utc;
            """, provider);
    }

    public async Task<bool> DeleteOidcProviderAsync(string providerId, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        return (await conn.ExecuteAsync("DELETE FROM sentinel_oidc_providers WHERE provider_id = @providerId;", new { providerId })) > 0;
    }

    public async Task<SentinelSamlProviderRecord?> GetSamlProviderAsync(string providerId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var row = await conn.QuerySingleOrDefaultAsync<SamlProviderRow>(
            "SELECT * FROM sentinel_saml_providers WHERE provider_id = @providerId;", new { providerId });
        return row?.ToEntity();
    }

    public async Task<IReadOnlyList<SentinelSamlProviderRecord>> ListSamlProvidersAsync(string orgId, CancellationToken ct = default)
    {
        await using var conn = OpenRo();
        var rows = await conn.QueryAsync<SamlProviderRow>(
            "SELECT * FROM sentinel_saml_providers WHERE org_id = @orgId ORDER BY display_name ASC;", new { orgId });
        return rows.Select(r => r.ToEntity()).ToList();
    }

    public async Task UpsertSamlProviderAsync(SentinelSamlProviderRecord provider, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        await conn.ExecuteAsync("""
            INSERT INTO sentinel_saml_providers (
              provider_id, org_id, display_name, provider_type, idp_entity_id, sso_url, idp_certificate_pem, sp_entity_id,
              enabled, auto_provision_users, default_app_ids_json, default_access_policy_ids_json,
              email_attribute, display_name_attribute, groups_attribute, group_mappings_json, created_at_utc, updated_at_utc
            ) VALUES (
              @ProviderId, @OrgId, @DisplayName, @ProviderType, @IdpEntityId, @SsoUrl, @IdpCertificatePem, @SpEntityId,
              @Enabled, @AutoProvisionUsers, @DefaultAppIdsJson::jsonb, @DefaultAccessPolicyIdsJson::jsonb,
              @EmailAttribute, @DisplayNameAttribute, @GroupsAttribute, @GroupMappingsJson::jsonb, @CreatedAtUtc, @UpdatedAtUtc
            )
            ON CONFLICT (provider_id) DO UPDATE SET
              display_name = EXCLUDED.display_name,
              provider_type = EXCLUDED.provider_type,
              idp_entity_id = EXCLUDED.idp_entity_id,
              sso_url = EXCLUDED.sso_url,
              idp_certificate_pem = EXCLUDED.idp_certificate_pem,
              sp_entity_id = EXCLUDED.sp_entity_id,
              enabled = EXCLUDED.enabled,
              auto_provision_users = EXCLUDED.auto_provision_users,
              default_app_ids_json = EXCLUDED.default_app_ids_json,
              default_access_policy_ids_json = EXCLUDED.default_access_policy_ids_json,
              email_attribute = EXCLUDED.email_attribute,
              display_name_attribute = EXCLUDED.display_name_attribute,
              groups_attribute = EXCLUDED.groups_attribute,
              group_mappings_json = EXCLUDED.group_mappings_json,
              updated_at_utc = EXCLUDED.updated_at_utc;
            """, provider);
    }

    public async Task<bool> DeleteSamlProviderAsync(string providerId, CancellationToken ct = default)
    {
        await using var conn = OpenRw();
        return (await conn.ExecuteAsync("DELETE FROM sentinel_saml_providers WHERE provider_id = @providerId;", new { providerId })) > 0;
    }

    // Trimmed-safe Dapper POCOs
    private sealed class OrgRow
    {
        public string org_id { get; set; } = "";
        public string display_name { get; set; } = "";
        public bool require_mfa_for_admins { get; set; }
        public string created_by_user_id { get; set; } = "";
        public DateTime created_at_utc { get; set; }
        public DateTime updated_at_utc { get; set; }
        public SentinelOrganization ToEntity() => new(org_id, display_name, require_mfa_for_admins, created_by_user_id, ToUtcOffset(created_at_utc), ToUtcOffset(updated_at_utc));
    }

    private sealed class UserRow
    {
        public string user_id { get; set; } = "";
        public string org_id { get; set; } = "";
        public string email { get; set; } = "";
        public string display_name { get; set; } = "";
        public string role { get; set; } = "";
        public string? password_hash { get; set; }
        public string status { get; set; } = "Active";
        public string auth_provider { get; set; } = "local";
        public string? external_subject { get; set; }
        public bool totp_enabled { get; set; }
        public string? totp_secret_protected { get; set; }
        public string? totp_pending_secret_protected { get; set; }
        public string? totp_recovery_hashes_json { get; set; }
        public long? last_totp_step { get; set; }
        public int failed_login_attempts { get; set; }
        public DateTime? lockout_until_utc { get; set; }
        public bool must_change_password { get; set; }
        public string created_by { get; set; } = "";
        public DateTime created_at_utc { get; set; }
        public DateTime? last_login_at_utc { get; set; }
        public SentinelUser ToEntity() => new(
            user_id, org_id, email, display_name, role, password_hash, status, auth_provider, external_subject,
            totp_enabled, totp_secret_protected, totp_pending_secret_protected, totp_recovery_hashes_json, last_totp_step,
            failed_login_attempts, ToNullableUtcOffset(lockout_until_utc), must_change_password, created_by,
            ToUtcOffset(created_at_utc), ToNullableUtcOffset(last_login_at_utc));
    }

    private sealed class AccessPolicyRow
    {
        public string access_policy_id { get; set; } = "";
        public string org_id { get; set; } = "";
        public string display_name { get; set; } = "";
        public string? description { get; set; }
        public string policy_json { get; set; } = "{}";
        public bool is_system_default { get; set; }
        public string created_by { get; set; } = "";
        public DateTime created_at_utc { get; set; }
        public DateTime updated_at_utc { get; set; }
        public SentinelAccessPolicyRecord ToEntity() => new(
            access_policy_id, org_id, display_name, description, policy_json, is_system_default, created_by,
            ToUtcOffset(created_at_utc), ToUtcOffset(updated_at_utc));
    }

    private sealed class OidcProviderRow
    {
        public string provider_id { get; set; } = "";
        public string org_id { get; set; } = "";
        public string display_name { get; set; } = "";
        public string provider_type { get; set; } = "";
        public string issuer_url { get; set; } = "";
        public string client_id { get; set; } = "";
        public string? client_secret_protected { get; set; }
        public string scopes { get; set; } = "openid profile email";
        public bool enabled { get; set; }
        public bool auto_provision_users { get; set; }
        public string default_app_ids_json { get; set; } = "[]";
        public string default_access_policy_ids_json { get; set; } = "[]";
        public string? group_claim_name { get; set; }
        public string? group_mappings_json { get; set; }
        public DateTime created_at_utc { get; set; }
        public DateTime updated_at_utc { get; set; }
        public SentinelOidcProviderRecord ToEntity() => new(
            provider_id, org_id, display_name, provider_type, issuer_url, client_id, client_secret_protected,
            scopes, enabled, auto_provision_users, default_app_ids_json, default_access_policy_ids_json,
            group_claim_name, group_mappings_json, ToUtcOffset(created_at_utc), ToUtcOffset(updated_at_utc));
    }

    private sealed class SamlProviderRow
    {
        public string provider_id { get; set; } = "";
        public string org_id { get; set; } = "";
        public string display_name { get; set; } = "";
        public string provider_type { get; set; } = "";
        public string idp_entity_id { get; set; } = "";
        public string sso_url { get; set; } = "";
        public string idp_certificate_pem { get; set; } = "";
        public string? sp_entity_id { get; set; }
        public bool enabled { get; set; }
        public bool auto_provision_users { get; set; }
        public string default_app_ids_json { get; set; } = "[]";
        public string default_access_policy_ids_json { get; set; } = "[]";
        public string email_attribute { get; set; } = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
        public string display_name_attribute { get; set; } = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
        public string? groups_attribute { get; set; }
        public string? group_mappings_json { get; set; }
        public DateTime created_at_utc { get; set; }
        public DateTime updated_at_utc { get; set; }
        public SentinelSamlProviderRecord ToEntity() => new(
            provider_id, org_id, display_name, provider_type, idp_entity_id, sso_url, idp_certificate_pem, sp_entity_id,
            enabled, auto_provision_users, default_app_ids_json, default_access_policy_ids_json,
            email_attribute, display_name_attribute, groups_attribute, group_mappings_json,
            ToUtcOffset(created_at_utc), ToUtcOffset(updated_at_utc));
    }
}
