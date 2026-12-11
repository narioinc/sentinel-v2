using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Application.Services;

/// <summary>
/// Manages Sentinel Organization bootstrap, unified Admin/Developer users,
/// org-managed Sentinel Access Policies, Email/UserId + Password login,
/// optional RFC 6238 TOTP 2FA, and Federated OIDC/SAML 2.0 providers (Okta, Entra ID, Keycloak, etc.).
/// </summary>
public sealed class OrgIdentityService(
    IOrgIdentityStore store,
    IdentityCryptoAndTotpService crypto,
    TimeProvider clock,
    IConfiguration? configuration = null,
    ISentinelEditionInfo? editionInfo = null,
    ISamlCertificateValidator? samlCertificateValidator = null)
{
    public const string DefaultDeveloperAccessPolicyId = "default-policy-developer";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private bool AllowInsecureIdpUrls =>
        string.Equals(configuration?["Auth:AllowInsecureIdpUrls"], "true", StringComparison.OrdinalIgnoreCase);

    public async Task<AuthBootstrapStatusDto> GetBootstrapStatusAsync(CancellationToken ct = default)
    {
        var org = await store.GetPrimaryOrganizationAsync(ct);
        if (org is null)
            return new AuthBootstrapStatusDto(false, null, null, []);

        var providers = (await store.ListOidcProvidersAsync(org.OrgId, ct))
            .Where(p => p.Enabled)
            .Select(p => new PublicOidcProviderDto(p.ProviderId, p.DisplayName, p.ProviderType))
            .ToList();

        var samlProviders = (editionInfo?.IsFeatureEnabled(SentinelFeatures.SamlSso) ?? false)
            ? (await store.ListSamlProvidersAsync(org.OrgId, ct))
                .Where(p => p.Enabled)
                .Select(p => new PublicSamlProviderDto(p.ProviderId, p.DisplayName, p.ProviderType))
                .ToList()
            : [];

        return new AuthBootstrapStatusDto(true, org.OrgId, org.DisplayName, providers, samlProviders);
    }

    public async Task<LoginResponse> BootstrapOrganizationAsync(BootstrapOrganizationRequest req, CancellationToken ct = default)
    {
        if (await store.GetPrimaryOrganizationAsync(ct) is not null)
            throw new AuthzValidationException("Sentinel organization is already initialized. Sign in as an Admin to add users.");

        return await RegisterAccountAsync(req, ct);
    }

    /// <summary>
    /// Self-service registration for any new user not yet in Sentinel.
    /// Silently creates a dedicated Sentinel Organization for the user, seeds its default Developer
    /// Access Policy, assigns the user as Admin, and signs them in immediately.
    /// </summary>
    public async Task<LoginResponse> RegisterAccountAsync(BootstrapOrganizationRequest req, CancellationToken ct = default)
    {
        ValidateUserFields(req.UserId, req.Email, req.DisplayName);
        ValidatePassword(req.Password);
        if (string.IsNullOrWhiteSpace(req.OrgName))
            throw new AuthzValidationException("Organization name is required.");

        if (await store.GetUserByIdentifierAsync(req.UserId, ct) is not null)
            throw new AuthzValidationException($"User ID '{req.UserId}' is already registered.");
        if (await store.GetUserByIdentifierAsync(req.Email, ct) is not null)
            throw new AuthzValidationException($"Email '{req.Email}' is already registered.");

        var now = clock.GetUtcNow();
        var isFirstOrg = await store.GetPrimaryOrganizationAsync(ct) is null;
        var userId = req.UserId.Trim();
        var orgId = !string.IsNullOrWhiteSpace(req.OrgId)
            ? req.OrgId.Trim().ToLowerInvariant()
            : isFirstOrg
                ? "org_default"
                : $"org_{Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(5))}";

        var org = new SentinelOrganization(orgId, req.OrgName.Trim(), false, userId, now, now);
        await store.UpsertOrganizationAsync(org, ct);

        var defaultPolicyId = isFirstOrg ? DefaultDeveloperAccessPolicyId : $"{orgId}:{DefaultDeveloperAccessPolicyId}";
        var defaultDevPolicy = new AppKeyPolicyDto([
            new AppKeyPolicyStatementDto("Allow", ["policies"], ["read", "write", "activate", "generate"]),
            new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"]),
            new AppKeyPolicyStatementDto("Allow", ["audit"], ["read"]),
            new AppKeyPolicyStatementDto("Allow", ["playground"], ["*"]),
            new AppKeyPolicyStatementDto("Deny", ["keys"], ["*"])
        ]);

        await store.UpsertAccessPolicyAsync(new SentinelAccessPolicyRecord(
            AccessPolicyId: defaultPolicyId,
            OrgId: orgId,
            DisplayName: "Default Policy Developer",
            Description: "Allows developers to create, publish, activate, and rollback policies, use Playground, and view audit logs on their assigned apps.",
            PolicyJson: JsonSerializer.Serialize(defaultDevPolicy, JsonOpts),
            IsSystemDefault: true,
            CreatedBy: userId,
            CreatedAtUtc: now,
            UpdatedAtUtc: now), ct);

        var adminUser = new SentinelUser(
            UserId: userId,
            OrgId: orgId,
            Email: req.Email.Trim().ToLowerInvariant(),
            DisplayName: req.DisplayName.Trim(),
            Role: "Admin",
            PasswordHash: crypto.HashPassword(req.Password),
            Status: "Active",
            AuthProvider: "local",
            ExternalSubject: null,
            TotpEnabled: false,
            TotpSecretProtected: null,
            TotpPendingSecretProtected: null,
            TotpRecoveryHashesJson: null,
            LastTotpStep: null,
            FailedLoginAttempts: 0,
            LockoutUntilUtc: null,
            MustChangePassword: false,
            CreatedBy: userId,
            CreatedAtUtc: now,
            LastLoginAtUtc: now);

        await store.UpsertUserAsync(adminUser, ct);

        var token = crypto.CreateSessionToken(adminUser.UserId, adminUser.OrgId, adminUser.Role, now);
        var dto = await BuildAuthenticatedUserAsync(adminUser, org, ct);
        return new LoginResponse(true, false, null, token, dto);
    }

    public async Task<LoginResponse> LoginAsync(LoginRequest req, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(req.Identifier) || string.IsNullOrWhiteSpace(req.Password))
            throw new UnauthorizedAccessException("Invalid email/userId or password.");

        var user = await store.GetUserByIdentifierAsync(req.Identifier, ct);
        if (user is null || !string.Equals(user.Status, "Active", StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Invalid email/userId or password.");

        if (!string.Equals(user.AuthProvider, "local", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(user.PasswordHash))
            throw new UnauthorizedAccessException($"This account signs in via federated provider '{user.AuthProvider}'.");

        var now = clock.GetUtcNow();
        if (user.LockoutUntilUtc.HasValue && user.LockoutUntilUtc.Value > now)
            throw new UnauthorizedAccessException("Account temporarily locked due to repeated failed login attempts. Try again shortly.");

        if (!crypto.VerifyPassword(req.Password, user.PasswordHash))
        {
            var failures = user.FailedLoginAttempts + 1;
            var lockout = failures >= 5 ? now.AddMinutes(10) : (DateTimeOffset?)null;
            await store.UpsertUserAsync(user with { FailedLoginAttempts = failures, LockoutUntilUtc = lockout }, ct);
            throw new UnauthorizedAccessException("Invalid email/userId or password.");
        }

        // Reset failure counters
        user = user with { FailedLoginAttempts = 0, LockoutUntilUtc = null };

        if (user.TotpEnabled)
        {
            await store.UpsertUserAsync(user, ct);
            var challenge = crypto.CreateMfaChallengeToken(user.UserId, user.OrgId, user.Role, now);
            return new LoginResponse(false, true, challenge, null, null);
        }

        user = user with { LastLoginAtUtc = now };
        await store.UpsertUserAsync(user, ct);

        var org = await store.GetOrganizationAsync(user.OrgId, ct)
            ?? throw new KeyNotFoundException("Organization not found.");
        var token = crypto.CreateSessionToken(user.UserId, user.OrgId, user.Role, now);
        var dto = await BuildAuthenticatedUserAsync(user, org, ct);
        return new LoginResponse(true, false, null, token, dto);
    }

    public async Task<LoginResponse> VerifyTwoFactorLoginAsync(VerifyTwoFactorLoginRequest req, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow();
        var challenge = crypto.ValidateToken(req.MfaChallengeToken, "mfa_challenge", now)
            ?? throw new UnauthorizedAccessException("2FA challenge token is invalid or expired.");

        var user = await store.GetUserByIdAsync(challenge.UserId, ct);
        if (user is null || !string.Equals(user.Status, "Active", StringComparison.OrdinalIgnoreCase) || !user.TotpEnabled)
            throw new UnauthorizedAccessException("2FA verification failed.");

        var secret = crypto.UnprotectSecret(user.TotpSecretProtected);
        var verified = false;
        long? nextLastStep = user.LastTotpStep;
        string? updatedRecoveryJson = user.TotpRecoveryHashesJson;

        if (!string.IsNullOrWhiteSpace(secret) &&
            crypto.VerifyTotpCode(secret, req.Code, now, user.LastTotpStep, out var matchedStep))
        {
            verified = true;
            nextLastStep = matchedStep;
        }
        else if (!string.IsNullOrWhiteSpace(user.TotpRecoveryHashesJson))
        {
            var hashes = JsonSerializer.Deserialize<List<string>>(user.TotpRecoveryHashesJson, JsonOpts) ?? [];
            var candidateHash = crypto.HashRecoveryCode(req.Code);
            if (hashes.Remove(candidateHash))
            {
                verified = true;
                updatedRecoveryJson = JsonSerializer.Serialize(hashes, JsonOpts);
            }
        }

        if (!verified)
            throw new UnauthorizedAccessException("Invalid 2FA authenticator code or recovery code.");

        user = user with { LastTotpStep = nextLastStep, TotpRecoveryHashesJson = updatedRecoveryJson, LastLoginAtUtc = now };
        await store.UpsertUserAsync(user, ct);

        var org = await store.GetOrganizationAsync(user.OrgId, ct)
            ?? throw new KeyNotFoundException("Organization not found.");
        var token = crypto.CreateSessionToken(user.UserId, user.OrgId, user.Role, now);
        var dto = await BuildAuthenticatedUserAsync(user, org, ct);
        return new LoginResponse(true, false, null, token, dto);
    }

    public async Task<AuthenticatedUserDto?> GetAuthenticatedUserAsync(string userId, CancellationToken ct = default)
    {
        var user = await store.GetUserByIdAsync(userId, ct);
        if (user is null || !string.Equals(user.Status, "Active", StringComparison.OrdinalIgnoreCase))
            return null;

        var org = await store.GetOrganizationAsync(user.OrgId, ct);
        if (org is null) return null;
        return await BuildAuthenticatedUserAsync(user, org, ct);
    }

    public async Task ChangePasswordAsync(string userId, ChangePasswordRequest req, CancellationToken ct = default)
    {
        var user = await store.GetUserByIdAsync(userId, ct) ?? throw new KeyNotFoundException("User not found.");
        if (!crypto.VerifyPassword(req.CurrentPassword, user.PasswordHash))
            throw new AuthzValidationException("Current password is incorrect.");
        ValidatePassword(req.NewPassword);

        await store.UpsertUserAsync(user with
        {
            PasswordHash = crypto.HashPassword(req.NewPassword),
            MustChangePassword = false
        }, ct);
    }

    // --- Optional TOTP 2FA Enrollment & Management ---
    public async Task<EnrollTwoFactorResponse> BeginTwoFactorEnrollmentAsync(string userId, CancellationToken ct = default)
    {
        var user = await store.GetUserByIdAsync(userId, ct) ?? throw new KeyNotFoundException("User not found.");
        var base32Secret = crypto.GenerateBase32Secret();
        var protectedPending = crypto.ProtectSecret(base32Secret);

        await store.UpsertUserAsync(user with { TotpPendingSecretProtected = protectedPending }, ct);

        var issuer = "Sentinel";
        var accountLabel = user.Email;
        return new EnrollTwoFactorResponse(
            ManualEntryKey: base32Secret,
            FormattedManualKey: crypto.FormatManualKey(base32Secret),
            OtpAuthUri: crypto.BuildOtpAuthUri(issuer, accountLabel, base32Secret),
            Issuer: issuer,
            AccountLabel: accountLabel);
    }

    public async Task<ConfirmTwoFactorResponse> ConfirmTwoFactorEnrollmentAsync(string userId, ConfirmTwoFactorRequest req, CancellationToken ct = default)
    {
        var user = await store.GetUserByIdAsync(userId, ct) ?? throw new KeyNotFoundException("User not found.");
        var pendingSecret = crypto.UnprotectSecret(user.TotpPendingSecretProtected)
            ?? throw new AuthzValidationException("No pending 2FA enrollment found. Start enrollment first.");

        var now = clock.GetUtcNow();
        if (!crypto.VerifyTotpCode(pendingSecret, req.Code, now, null, out var matchedStep))
            throw new AuthzValidationException("Invalid 6-digit authenticator code. Ensure your device clock is accurate and try again.");

        var recoveryCodes = crypto.GenerateRecoveryCodes(8);
        var recoveryHashes = recoveryCodes.Select(crypto.HashRecoveryCode).ToList();

        await store.UpsertUserAsync(user with
        {
            TotpEnabled = true,
            TotpSecretProtected = user.TotpPendingSecretProtected,
            TotpPendingSecretProtected = null,
            TotpRecoveryHashesJson = JsonSerializer.Serialize(recoveryHashes, JsonOpts),
            LastTotpStep = matchedStep
        }, ct);

        return new ConfirmTwoFactorResponse(true, recoveryCodes);
    }

    public async Task DisableTwoFactorAsync(string userId, DisableTwoFactorRequest req, CancellationToken ct = default)
    {
        var user = await store.GetUserByIdAsync(userId, ct) ?? throw new KeyNotFoundException("User not found.");
        if (!user.TotpEnabled) return;

        if (!string.IsNullOrWhiteSpace(user.PasswordHash) && !crypto.VerifyPassword(req.CurrentPassword, user.PasswordHash))
            throw new AuthzValidationException("Current password is incorrect.");

        var secret = crypto.UnprotectSecret(user.TotpSecretProtected);
        if (string.IsNullOrWhiteSpace(secret) || !crypto.VerifyTotpCode(secret, req.Code, clock.GetUtcNow(), null, out _))
            throw new AuthzValidationException("Invalid 6-digit authenticator code.");

        await store.UpsertUserAsync(user with
        {
            TotpEnabled = false,
            TotpSecretProtected = null,
            TotpPendingSecretProtected = null,
            TotpRecoveryHashesJson = null,
            LastTotpStep = null
        }, ct);
    }

    // --- Organization & User Management (Admin Only) ---
    public async Task<OrganizationSummaryDto> GetOrganizationSummaryAsync(CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        var users = await store.ListUsersAsync(org.OrgId, ct);
        var policies = await store.ListAccessPoliciesAsync(org.OrgId, ct);
        var providers = await store.ListOidcProvidersAsync(org.OrgId, ct);
        return new OrganizationSummaryDto(
            org.OrgId,
            org.DisplayName,
            org.RequireMfaForAdmins,
            users.Count,
            users.Count(u => u.Role == "Admin" && u.Status == "Active"),
            users.Count(u => u.Role == "Developer" && u.Status == "Active"),
            policies.Count,
            providers.Count,
            org.CreatedAtUtc);
    }

    public async Task<IReadOnlyList<OrgUserDto>> ListUsersAsync(CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        var users = await store.ListUsersAsync(org.OrgId, ct);
        var result = new List<OrgUserDto>(users.Count);
        foreach (var u in users)
        {
            var apps = await store.GetUserAppIdsAsync(u.UserId, ct);
            var pols = await store.GetUserAccessPolicyIdsAsync(u.UserId, ct);
            result.Add(ToOrgUserDto(u, apps, pols));
        }
        return result;
    }

    public async Task<OrgUserDto> CreateUserAsync(CreateOrgUserRequest req, string actor, CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        ValidateUserFields(req.UserId, req.Email, req.DisplayName);
        var role = NormalizeRole(req.Role);

        if (await store.GetUserByIdentifierAsync(req.UserId, ct) is not null)
            throw new AuthzValidationException($"User ID '{req.UserId}' already exists.");
        if (await store.GetUserByIdentifierAsync(req.Email, ct) is not null)
            throw new AuthzValidationException($"Email '{req.Email}' is already registered.");

        var provider = string.IsNullOrWhiteSpace(req.AuthProvider) ? "local" : req.AuthProvider.Trim();
        string? passwordHash = null;
        if (string.Equals(provider, "local", StringComparison.OrdinalIgnoreCase))
        {
            ValidatePassword(req.Password ?? "");
            passwordHash = crypto.HashPassword(req.Password!);
        }

        var now = clock.GetUtcNow();
        var user = new SentinelUser(
            UserId: req.UserId.Trim(),
            OrgId: org.OrgId,
            Email: req.Email.Trim().ToLowerInvariant(),
            DisplayName: req.DisplayName.Trim(),
            Role: role,
            PasswordHash: passwordHash,
            Status: "Active",
            AuthProvider: provider,
            ExternalSubject: null,
            TotpEnabled: false,
            TotpSecretProtected: null,
            TotpPendingSecretProtected: null,
            TotpRecoveryHashesJson: null,
            LastTotpStep: null,
            FailedLoginAttempts: 0,
            LockoutUntilUtc: null,
            MustChangePassword: false,
            CreatedBy: actor,
            CreatedAtUtc: now,
            LastLoginAtUtc: null);

        var assignedApps = req.AssignedAppIds ?? [];
        var assignedPols = role == "Developer"
            ? (req.AssignedAccessPolicyIds is { Count: > 0 } ? req.AssignedAccessPolicyIds : [GetDefaultAccessPolicyIdForOrg(org.OrgId)])
            : [];

        await EnsureAccessPoliciesBelongToOrgAsync(org.OrgId, assignedPols, ct);

        await store.UpsertUserAsync(user, ct);
        await store.SetUserAppIdsAsync(user.UserId, assignedApps, actor, ct);
        await store.SetUserAccessPolicyIdsAsync(user.UserId, assignedPols, actor, ct);

        return ToOrgUserDto(user, assignedApps, assignedPols);
    }

    public async Task<OrgUserDto> UpdateUserAsync(string userId, UpdateOrgUserRequest req, string actor, CancellationToken ct = default, string? callerOrgId = null)
    {
        var user = await store.GetUserByIdAsync(userId, ct)
            ?? throw new KeyNotFoundException($"User '{userId}' not found.");

        if (!string.IsNullOrWhiteSpace(callerOrgId) && !string.Equals(user.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
            throw new CrossOrgAccessException($"User '{userId}' does not belong to your organization.");

        if (req.AssignedAccessPolicyIds is not null)
            await EnsureAccessPoliciesBelongToOrgAsync(user.OrgId, req.AssignedAccessPolicyIds, ct);

        var nextRole = req.Role is not null ? NormalizeRole(req.Role) : user.Role;
        var nextStatus = req.Status is not null
            ? (string.Equals(req.Status, "Disabled", StringComparison.OrdinalIgnoreCase) ? "Disabled" : "Active")
            : user.Status;

        // Safety invariant: never demote or disable the last active Admin
        if (user.Role == "Admin" && user.Status == "Active" && (nextRole != "Admin" || nextStatus != "Active"))
        {
            var allUsers = await store.ListUsersAsync(user.OrgId, ct);
            var remainingAdmins = allUsers.Count(u => u.Role == "Admin" && u.Status == "Active" && !string.Equals(u.UserId, user.UserId, StringComparison.OrdinalIgnoreCase));
            if (remainingAdmins == 0)
                throw new AuthzValidationException("Cannot demote or disable the last active Admin in the organization.");
        }

        var updated = user with
        {
            DisplayName = !string.IsNullOrWhiteSpace(req.DisplayName) ? req.DisplayName.Trim() : user.DisplayName,
            Role = nextRole,
            Status = nextStatus
        };
        await store.UpsertUserAsync(updated, ct);

        if (req.AssignedAppIds is not null)
            await store.SetUserAppIdsAsync(user.UserId, req.AssignedAppIds, actor, ct);
        if (req.AssignedAccessPolicyIds is not null)
            await store.SetUserAccessPolicyIdsAsync(user.UserId, req.AssignedAccessPolicyIds, actor, ct);

        var apps = await store.GetUserAppIdsAsync(user.UserId, ct);
        var pols = await store.GetUserAccessPolicyIdsAsync(user.UserId, ct);
        return ToOrgUserDto(updated, apps, pols);
    }

    public async Task ResetUserTwoFactorAsync(string userId, CancellationToken ct = default, string? callerOrgId = null)
    {
        var user = await store.GetUserByIdAsync(userId, ct) ?? throw new KeyNotFoundException($"User '{userId}' not found.");
        if (!string.IsNullOrWhiteSpace(callerOrgId) && !string.Equals(user.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
            throw new CrossOrgAccessException($"User '{userId}' does not belong to your organization.");

        await store.UpsertUserAsync(user with
        {
            TotpEnabled = false,
            TotpSecretProtected = null,
            TotpPendingSecretProtected = null,
            TotpRecoveryHashesJson = null,
            LastTotpStep = null
        }, ct);
    }

    // --- Org-Managed Sentinel Access Policies (Admin Only) ---
    public async Task<IReadOnlyList<SentinelAccessPolicyDto>> ListAccessPoliciesAsync(CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        var records = await store.ListAccessPoliciesAsync(org.OrgId, ct);
        var result = new List<SentinelAccessPolicyDto>(records.Count);
        foreach (var r in records)
        {
            var count = await store.CountUsersWithAccessPolicyAsync(r.AccessPolicyId, ct);
            result.Add(ToAccessPolicyDto(r, count));
        }
        return result;
    }

    public async Task<SentinelAccessPolicyDto> UpsertAccessPolicyAsync(UpsertSentinelAccessPolicyRequest req, string actor, CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        if (string.IsNullOrWhiteSpace(req.AccessPolicyId) || string.IsNullOrWhiteSpace(req.DisplayName))
            throw new AuthzValidationException("accessPolicyId and displayName are required.");

        var normalized = AppKeyPolicyEvaluator.ValidateAndNormalize(req.Policy);
        var normalizedId = req.AccessPolicyId.Trim().ToLowerInvariant();
        var existing = await store.GetAccessPolicyAsync(normalizedId, ct);
        if (existing is not null && !string.Equals(existing.OrgId, org.OrgId, StringComparison.Ordinal))
            throw new CrossOrgAccessException($"Access Policy '{normalizedId}' belongs to another organization.");

        var now = clock.GetUtcNow();

        var record = new SentinelAccessPolicyRecord(
            AccessPolicyId: normalizedId,
            OrgId: org.OrgId,
            DisplayName: req.DisplayName.Trim(),
            Description: req.Description?.Trim(),
            PolicyJson: JsonSerializer.Serialize(normalized, JsonOpts),
            IsSystemDefault: existing?.IsSystemDefault ?? false,
            CreatedBy: existing?.CreatedBy ?? actor,
            CreatedAtUtc: existing?.CreatedAtUtc ?? now,
            UpdatedAtUtc: now);

        await store.UpsertAccessPolicyAsync(record, ct);
        var count = await store.CountUsersWithAccessPolicyAsync(record.AccessPolicyId, ct);
        return ToAccessPolicyDto(record, count);
    }

    public async Task<bool> DeleteAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default, string? callerOrgId = null)
    {
        var existing = await store.GetAccessPolicyAsync(accessPolicyId, ct);
        if (existing is null) return false;
        if (!string.IsNullOrWhiteSpace(callerOrgId) && !string.Equals(existing.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
            throw new CrossOrgAccessException($"Access Policy '{accessPolicyId}' does not belong to your organization.");
        if (existing.IsSystemDefault)
            throw new AuthzValidationException("The system default Sentinel Access Policy cannot be deleted.");
        var assignedCount = await store.CountUsersWithAccessPolicyAsync(accessPolicyId, ct);
        if (assignedCount > 0)
            throw new AuthzValidationException($"Cannot delete Access Policy '{accessPolicyId}' while assigned to {assignedCount} developer(s).");
        return await store.DeleteAccessPolicyAsync(accessPolicyId, ct);
    }

    // --- Federated OIDC Providers (Okta, Azure B2C, AWS Cognito, etc.) ---
    public async Task<IReadOnlyList<OidcProviderDto>> ListOidcProvidersAsync(CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        var list = await store.ListOidcProvidersAsync(org.OrgId, ct);
        return list.Select(ToOidcProviderDto).ToList();
    }

    public async Task<OidcProviderDto> UpsertOidcProviderAsync(UpsertOidcProviderRequest req, CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        if (string.IsNullOrWhiteSpace(req.ProviderId) || string.IsNullOrWhiteSpace(req.IssuerUrl) || string.IsNullOrWhiteSpace(req.ClientId))
            throw new AuthzValidationException("providerId, issuerUrl, and clientId are required.");

        ValidateSafeOidcIssuerUrl(req.IssuerUrl);

        var normalizedProviderId = req.ProviderId.Trim().ToLowerInvariant();
        var existing = await store.GetOidcProviderAsync(normalizedProviderId, ct);
        if (existing is not null && !string.Equals(existing.OrgId, org.OrgId, StringComparison.Ordinal))
            throw new CrossOrgAccessException($"OIDC provider '{normalizedProviderId}' belongs to another organization.");

        if (req.DefaultAccessPolicyIds is { Count: > 0 })
            await EnsureAccessPoliciesBelongToOrgAsync(org.OrgId, req.DefaultAccessPolicyIds, ct);

        var now = clock.GetUtcNow();
        var protectedSecret = !string.IsNullOrWhiteSpace(req.ClientSecret)
            ? crypto.ProtectSecret(req.ClientSecret.Trim())
            : existing?.ClientSecretProtected;

        var record = new SentinelOidcProviderRecord(
            ProviderId: normalizedProviderId,
            OrgId: org.OrgId,
            DisplayName: string.IsNullOrWhiteSpace(req.DisplayName) ? req.ProviderId.Trim() : req.DisplayName.Trim(),
            ProviderType: string.IsNullOrWhiteSpace(req.ProviderType) ? "GenericOidc" : req.ProviderType.Trim(),
            IssuerUrl: req.IssuerUrl.Trim().TrimEnd('/'),
            ClientId: req.ClientId.Trim(),
            ClientSecretProtected: protectedSecret,
            Scopes: string.IsNullOrWhiteSpace(req.Scopes) ? "openid profile email" : req.Scopes.Trim(),
            Enabled: req.Enabled,
            AutoProvisionUsers: req.AutoProvisionUsers,
            DefaultAppIdsJson: JsonSerializer.Serialize(req.DefaultAppIds ?? [], JsonOpts),
            DefaultAccessPolicyIdsJson: JsonSerializer.Serialize(
                req.DefaultAccessPolicyIds is { Count: > 0 } ? req.DefaultAccessPolicyIds : [GetDefaultAccessPolicyIdForOrg(org.OrgId)], JsonOpts),
            GroupClaimName: string.IsNullOrWhiteSpace(req.GroupClaimName) ? null : req.GroupClaimName.Trim(),
            GroupMappingsJson: req.GroupMappings is not null ? JsonSerializer.Serialize(req.GroupMappings, JsonOpts) : null,
            CreatedAtUtc: existing?.CreatedAtUtc ?? now,
            UpdatedAtUtc: now);

        await store.UpsertOidcProviderAsync(record, ct);
        return ToOidcProviderDto(record);
    }

    private void ValidateSafeOidcIssuerUrl(string rawUrl)
    {
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            throw new AuthzValidationException($"Invalid IdP URL '{rawUrl}'.");
        if (AllowInsecureIdpUrls && (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) || string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            return;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new AuthzValidationException("OIDC issuerUrl must use https://.");

        var host = uri.Host.Trim().ToLowerInvariant();
        if (host is "localhost" or "localhost.localdomain" || host.EndsWith(".local", StringComparison.Ordinal))
            throw new AuthzValidationException($"OIDC issuerUrl host '{host}' is not permitted.");

        if (System.Net.IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (System.Net.IPAddress.IsLoopback(ip))
                throw new AuthzValidationException("OIDC issuerUrl cannot target loopback addresses.");
            var bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && bytes.Length == 4)
            {
                if (bytes[0] == 10
                    || bytes[0] == 127
                    || bytes[0] == 0
                    || (bytes[0] == 169 && bytes[1] == 254)
                    || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                    || (bytes[0] == 192 && bytes[1] == 168))
                {
                    throw new AuthzValidationException("OIDC issuerUrl cannot target private, link-local, or metadata IP addresses.");
                }
            }
            else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && bytes.Length == 16)
            {
                if ((bytes[0] & 0xFE) == 0xFC || (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80))
                    throw new AuthzValidationException("OIDC issuerUrl cannot target private or link-local IPv6 addresses.");
            }
        }
    }

    public async Task<bool> DeleteOidcProviderAsync(string providerId, CancellationToken ct = default, string? callerOrgId = null)
    {
        var existing = await store.GetOidcProviderAsync(providerId, ct);
        if (existing is null) return false;
        if (!string.IsNullOrWhiteSpace(callerOrgId) && !string.Equals(existing.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
            throw new CrossOrgAccessException($"OIDC provider '{providerId}' does not belong to your organization.");
        return await store.DeleteOidcProviderAsync(providerId, ct);
    }

    public async Task<(SentinelOidcProviderRecord Provider, string? ClientSecret)?> GetOidcProviderForLoginAsync(string providerId, CancellationToken ct = default)
    {
        var p = await store.GetOidcProviderAsync(providerId, ct);
        if (p is null || !p.Enabled) return null;
        return (p, crypto.UnprotectSecret(p.ClientSecretProtected));
    }

    // --- Federated SAML 2.0 Providers (Admin Only) ---
    public async Task<IReadOnlyList<SamlProviderDto>> ListSamlProvidersAsync(CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        var list = await store.ListSamlProvidersAsync(org.OrgId, ct);
        return list.Select(ToSamlProviderDto).ToList();
    }

    public async Task<SamlProviderDto> UpsertSamlProviderAsync(UpsertSamlProviderRequest req, CancellationToken ct = default, string? orgId = null)
    {
        var org = await RequireOrgAsync(orgId, ct);
        if (string.IsNullOrWhiteSpace(req.ProviderId) || string.IsNullOrWhiteSpace(req.IdpEntityId) || string.IsNullOrWhiteSpace(req.SsoUrl))
            throw new AuthzValidationException("providerId, idpEntityId, and ssoUrl are required.");

        ValidateSafeOidcIssuerUrl(req.SsoUrl);

        var normalizedProviderId = req.ProviderId.Trim().ToLowerInvariant();
        var existing = await store.GetSamlProviderAsync(normalizedProviderId, ct);
        if (existing is not null && !string.Equals(existing.OrgId, org.OrgId, StringComparison.Ordinal))
            throw new CrossOrgAccessException($"SAML provider '{normalizedProviderId}' belongs to another organization.");

        var certPem = !string.IsNullOrWhiteSpace(req.IdpCertificatePem)
            ? req.IdpCertificatePem.Trim()
            : existing?.IdpCertificatePem;
        if (string.IsNullOrWhiteSpace(certPem))
            throw new AuthzValidationException("idpCertificatePem (X.509 signing certificate in PEM format) is required.");

        try
        {
            if (samlCertificateValidator is null)
                throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
            samlCertificateValidator.ValidateCertificatePem(certPem);
        }
        catch (ArgumentException ex)
        {
            throw new AuthzValidationException(ex.Message);
        }

        if (req.DefaultAccessPolicyIds is { Count: > 0 })
            await EnsureAccessPoliciesBelongToOrgAsync(org.OrgId, req.DefaultAccessPolicyIds, ct);

        var now = clock.GetUtcNow();
        var record = new SentinelSamlProviderRecord(
            ProviderId: normalizedProviderId,
            OrgId: org.OrgId,
            DisplayName: string.IsNullOrWhiteSpace(req.DisplayName) ? req.ProviderId.Trim() : req.DisplayName.Trim(),
            ProviderType: string.IsNullOrWhiteSpace(req.ProviderType) ? "GenericSaml" : req.ProviderType.Trim(),
            IdpEntityId: req.IdpEntityId.Trim(),
            SsoUrl: req.SsoUrl.Trim(),
            IdpCertificatePem: certPem,
            SpEntityId: string.IsNullOrWhiteSpace(req.SpEntityId) ? null : req.SpEntityId.Trim(),
            Enabled: req.Enabled,
            AutoProvisionUsers: req.AutoProvisionUsers,
            DefaultAppIdsJson: JsonSerializer.Serialize(req.DefaultAppIds ?? [], JsonOpts),
            DefaultAccessPolicyIdsJson: JsonSerializer.Serialize(
                req.DefaultAccessPolicyIds is { Count: > 0 } ? req.DefaultAccessPolicyIds : [GetDefaultAccessPolicyIdForOrg(org.OrgId)], JsonOpts),
            EmailAttribute: string.IsNullOrWhiteSpace(req.EmailAttribute)
                ? "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
                : req.EmailAttribute.Trim(),
            DisplayNameAttribute: string.IsNullOrWhiteSpace(req.DisplayNameAttribute)
                ? "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
                : req.DisplayNameAttribute.Trim(),
            GroupsAttribute: string.IsNullOrWhiteSpace(req.GroupsAttribute) ? null : req.GroupsAttribute.Trim(),
            GroupMappingsJson: req.GroupMappings is not null ? JsonSerializer.Serialize(req.GroupMappings, JsonOpts) : null,
            CreatedAtUtc: existing?.CreatedAtUtc ?? now,
            UpdatedAtUtc: now);

        await store.UpsertSamlProviderAsync(record, ct);
        return ToSamlProviderDto(record);
    }

    public async Task<bool> DeleteSamlProviderAsync(string providerId, CancellationToken ct = default, string? callerOrgId = null)
    {
        var existing = await store.GetSamlProviderAsync(providerId, ct);
        if (existing is null) return false;
        if (!string.IsNullOrWhiteSpace(callerOrgId) && !string.Equals(existing.OrgId, callerOrgId.Trim(), StringComparison.Ordinal))
            throw new CrossOrgAccessException($"SAML provider '{providerId}' does not belong to your organization.");
        return await store.DeleteSamlProviderAsync(providerId, ct);
    }

    public async Task<SentinelSamlProviderRecord?> GetSamlProviderForLoginAsync(string providerId, CancellationToken ct = default)
    {
        var p = await store.GetSamlProviderAsync(providerId, ct);
        return p is not null && p.Enabled ? p : null;
    }

    public async Task<LoginResponse> CompleteSamlLoginAsync(
        SentinelSamlProviderRecord provider,
        ValidatedSamlAssertion assertion,
        CancellationToken ct = default)
    {
        // Reuse the exact same federated JIT provisioning, group-mapping & org_id isolation pipeline as OIDC
        var syntheticOidc = new SentinelOidcProviderRecord(
            ProviderId: provider.ProviderId,
            OrgId: provider.OrgId,
            DisplayName: provider.DisplayName,
            ProviderType: provider.ProviderType,
            IssuerUrl: provider.IdpEntityId,
            ClientId: provider.SpEntityId ?? provider.ProviderId,
            ClientSecretProtected: null,
            Scopes: "saml",
            Enabled: provider.Enabled,
            AutoProvisionUsers: provider.AutoProvisionUsers,
            DefaultAppIdsJson: provider.DefaultAppIdsJson,
            DefaultAccessPolicyIdsJson: provider.DefaultAccessPolicyIdsJson,
            GroupClaimName: provider.GroupsAttribute,
            GroupMappingsJson: provider.GroupMappingsJson,
            CreatedAtUtc: provider.CreatedAtUtc,
            UpdatedAtUtc: provider.UpdatedAtUtc);

        return await CompleteFederatedLoginAsync(
            syntheticOidc,
            externalSubject: assertion.NameId,
            email: assertion.Email,
            displayName: assertion.DisplayName,
            idpGroups: assertion.Groups,
            ct: ct);
    }

    /// <summary>
    /// Completes federated OIDC login after the IdP callback validates the ID token.
    /// Matches an existing Sentinel user (by external_subject or email) or JIT-provisions a Developer
    /// with the provider's configured default apps, Sentinel Access Policies, and optional IdP group mappings.
    /// </summary>
    public async Task<LoginResponse> CompleteFederatedLoginAsync(
        SentinelOidcProviderRecord provider,
        string externalSubject,
        string email,
        string displayName,
        IReadOnlyList<string>? idpGroups,
        CancellationToken ct = default)
    {
        var now = clock.GetUtcNow();
        var org = await store.GetOrganizationAsync(provider.OrgId, ct)
            ?? throw new KeyNotFoundException("Organization not found.");

        var user = await store.GetUserByExternalSubjectAsync(provider.ProviderId, externalSubject, ct)
                   ?? await store.GetUserByIdentifierAsync(email, ct);

        if (user is not null && !string.Equals(user.OrgId, provider.OrgId, StringComparison.Ordinal))
            throw new CrossOrgAccessException($"Federated user '{email}' belongs to a different Sentinel organization.");

        if (user is null)
        {
            if (!provider.AutoProvisionUsers)
                throw new UnauthorizedAccessException($"User '{email}' is not pre-provisioned in Sentinel and JIT auto-provisioning is disabled for '{provider.DisplayName}'.");

            var role = "Developer";
            var appIds = new HashSet<string>(JsonSerializer.Deserialize<List<string>>(provider.DefaultAppIdsJson, JsonOpts) ?? [], StringComparer.Ordinal);
            var polIds = new HashSet<string>(JsonSerializer.Deserialize<List<string>>(provider.DefaultAccessPolicyIdsJson, JsonOpts) ?? [DefaultDeveloperAccessPolicyId], StringComparer.OrdinalIgnoreCase);

            // Apply optional IdP group -> Sentinel Role / App / Access Policy mappings
            if (idpGroups is { Count: > 0 } && !string.IsNullOrWhiteSpace(provider.GroupMappingsJson))
            {
                var mappings = JsonSerializer.Deserialize<Dictionary<string, OidcGroupMappingDto>>(provider.GroupMappingsJson, JsonOpts);
                if (mappings is not null)
                {
                    foreach (var grp in idpGroups)
                    {
                        if (mappings.TryGetValue(grp, out var m))
                        {
                            if (string.Equals(m.Role, "Admin", StringComparison.OrdinalIgnoreCase))
                                role = "Admin";
                            if (m.AssignedAppIds is not null)
                                foreach (var a in m.AssignedAppIds) appIds.Add(a);
                            if (m.AssignedAccessPolicyIds is not null)
                                foreach (var p in m.AssignedAccessPolicyIds) polIds.Add(p);
                        }
                    }
                }
            }

            var generatedUserId = email.Split('@')[0].ToLowerInvariant() + "_" + externalSubject[..Math.Min(6, externalSubject.Length)];
            user = new SentinelUser(
                UserId: generatedUserId,
                OrgId: provider.OrgId,
                Email: email.Trim().ToLowerInvariant(),
                DisplayName: string.IsNullOrWhiteSpace(displayName) ? email : displayName.Trim(),
                Role: role,
                PasswordHash: null,
                Status: "Active",
                AuthProvider: provider.ProviderId,
                ExternalSubject: externalSubject,
                TotpEnabled: false,
                TotpSecretProtected: null,
                TotpPendingSecretProtected: null,
                TotpRecoveryHashesJson: null,
                LastTotpStep: null,
                FailedLoginAttempts: 0,
                LockoutUntilUtc: null,
                MustChangePassword: false,
                CreatedBy: $"oidc:{provider.ProviderId}",
                CreatedAtUtc: now,
                LastLoginAtUtc: now);

            await store.UpsertUserAsync(user, ct);
            await store.SetUserAppIdsAsync(user.UserId, appIds.ToList(), $"oidc:{provider.ProviderId}", ct);
            await store.SetUserAccessPolicyIdsAsync(user.UserId, polIds.ToList(), $"oidc:{provider.ProviderId}", ct);
        }
        else
        {
            if (!string.Equals(user.Status, "Active", StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("User account is disabled.");

            user = user with { ExternalSubject = externalSubject, LastLoginAtUtc = now };
            await store.UpsertUserAsync(user, ct);
        }

        var token = crypto.CreateSessionToken(user.UserId, user.OrgId, user.Role, now);
        var dto = await BuildAuthenticatedUserAsync(user, org, ct);
        return new LoginResponse(true, false, null, token, dto);
    }

    // --- Helpers ---
    private async Task<SentinelOrganization> RequireOrgAsync(string? orgId, CancellationToken ct) =>
        (!string.IsNullOrWhiteSpace(orgId)
            ? await store.GetOrganizationAsync(orgId, ct)
            : await store.GetPrimaryOrganizationAsync(ct))
        ?? throw new KeyNotFoundException("Sentinel organization is not yet initialized.");

    private async Task<AuthenticatedUserDto> BuildAuthenticatedUserAsync(SentinelUser user, SentinelOrganization org, CancellationToken ct)
    {
        var appIds = await store.GetUserAppIdsAsync(user.UserId, ct);
        var polIds = await store.GetUserAccessPolicyIdsAsync(user.UserId, ct);

        AppKeyPolicyDto? effectivePolicy = null;
        if (user.Role == "Developer")
        {
            var mergedStatements = new List<AppKeyPolicyStatementDto>();
            foreach (var pid in polIds)
            {
                var rec = await store.GetAccessPolicyAsync(pid, ct);
                if (rec is null) continue;
                var parsed = JsonSerializer.Deserialize<AppKeyPolicyDto>(rec.PolicyJson, JsonOpts);
                if (parsed?.Statements is not null)
                    mergedStatements.AddRange(parsed.Statements);
            }
            effectivePolicy = new AppKeyPolicyDto(mergedStatements);
        }

        return new AuthenticatedUserDto(
            UserId: user.UserId,
            OrgId: org.OrgId,
            OrgName: org.DisplayName,
            Email: user.Email,
            DisplayName: user.DisplayName,
            Role: user.Role,
            AuthProvider: user.AuthProvider,
            TotpEnabled: user.TotpEnabled,
            MustChangePassword: user.MustChangePassword,
            AssignedAppIds: appIds,
            AssignedAccessPolicyIds: polIds,
            EffectiveAccessPolicy: effectivePolicy);
    }

    private static OrgUserDto ToOrgUserDto(SentinelUser u, IReadOnlyList<string> apps, IReadOnlyList<string> pols) =>
        new(u.UserId, u.OrgId, u.Email, u.DisplayName, u.Role, u.Status, u.AuthProvider, u.TotpEnabled, apps, pols, u.CreatedBy, u.CreatedAtUtc, u.LastLoginAtUtc);

    private static SentinelAccessPolicyDto ToAccessPolicyDto(SentinelAccessPolicyRecord r, int assignedCount) =>
        new(r.AccessPolicyId, r.OrgId, r.DisplayName, r.Description,
            JsonSerializer.Deserialize<AppKeyPolicyDto>(r.PolicyJson, JsonOpts) ?? new AppKeyPolicyDto([]),
            r.IsSystemDefault, assignedCount, r.CreatedBy, r.CreatedAtUtc, r.UpdatedAtUtc);

    private static OidcProviderDto ToOidcProviderDto(SentinelOidcProviderRecord p) =>
        new(p.ProviderId, p.OrgId, p.DisplayName, p.ProviderType, p.IssuerUrl, p.ClientId,
            HasClientSecret: !string.IsNullOrWhiteSpace(p.ClientSecretProtected),
            p.Scopes, p.Enabled, p.AutoProvisionUsers,
            JsonSerializer.Deserialize<List<string>>(p.DefaultAppIdsJson, JsonOpts) ?? [],
            JsonSerializer.Deserialize<List<string>>(p.DefaultAccessPolicyIdsJson, JsonOpts) ?? [],
            p.GroupClaimName,
            string.IsNullOrWhiteSpace(p.GroupMappingsJson) ? null : JsonSerializer.Deserialize<Dictionary<string, OidcGroupMappingDto>>(p.GroupMappingsJson, JsonOpts),
            p.CreatedAtUtc, p.UpdatedAtUtc);

    private static SamlProviderDto ToSamlProviderDto(SentinelSamlProviderRecord p) =>
        new(p.ProviderId, p.OrgId, p.DisplayName, p.ProviderType, p.IdpEntityId, p.SsoUrl,
            HasCertificate: !string.IsNullOrWhiteSpace(p.IdpCertificatePem),
            p.SpEntityId, p.Enabled, p.AutoProvisionUsers,
            JsonSerializer.Deserialize<List<string>>(p.DefaultAppIdsJson, JsonOpts) ?? [],
            JsonSerializer.Deserialize<List<string>>(p.DefaultAccessPolicyIdsJson, JsonOpts) ?? [],
            p.EmailAttribute, p.DisplayNameAttribute, p.GroupsAttribute,
            string.IsNullOrWhiteSpace(p.GroupMappingsJson) ? null : JsonSerializer.Deserialize<Dictionary<string, OidcGroupMappingDto>>(p.GroupMappingsJson, JsonOpts),
            p.CreatedAtUtc, p.UpdatedAtUtc);

    private static void ValidateUserFields(string userId, string email, string displayName)
    {
        if (string.IsNullOrWhiteSpace(userId) || userId.Trim().Length < 3)
            throw new AuthzValidationException("userId must be at least 3 characters.");
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@'))
            throw new AuthzValidationException("A valid email address is required.");
        if (string.IsNullOrWhiteSpace(displayName))
            throw new AuthzValidationException("displayName is required.");
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            throw new AuthzValidationException("Password must be at least 8 characters long.");
    }

    private static string GetDefaultAccessPolicyIdForOrg(string orgId) =>
        string.Equals(orgId, "org_default", StringComparison.Ordinal)
            ? DefaultDeveloperAccessPolicyId
            : $"{orgId}:{DefaultDeveloperAccessPolicyId}";

    private async Task EnsureAccessPoliciesBelongToOrgAsync(string orgId, IReadOnlyList<string> policyIds, CancellationToken ct)
    {
        foreach (var pid in policyIds.Where(p => !string.IsNullOrWhiteSpace(p)))
        {
            var rec = await store.GetAccessPolicyAsync(pid.Trim(), ct);
            if (rec is not null && !string.Equals(rec.OrgId, orgId, StringComparison.Ordinal))
                throw new CrossOrgAccessException($"Access Policy '{pid}' belongs to another organization.");
        }
    }

    private static string NormalizeRole(string role) =>
        string.Equals(role?.Trim(), "Admin", StringComparison.OrdinalIgnoreCase) ? "Admin" :
        string.Equals(role?.Trim(), "Developer", StringComparison.OrdinalIgnoreCase) ? "Developer" :
        throw new AuthzValidationException($"Invalid role '{role}'. Must be 'Admin' or 'Developer'.");
}
