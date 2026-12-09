namespace Platform.Authz.Contracts.Dtos;

// ============================================================================
// Bootstrap, Login, Session & Optional TOTP 2FA DTOs
// ============================================================================
public sealed record PublicOidcProviderDto(
    string ProviderId,
    string DisplayName,
    string ProviderType);

public sealed record PublicSamlProviderDto(
    string ProviderId,
    string DisplayName,
    string ProviderType);

public sealed record AuthBootstrapStatusDto(
    bool Initialized,
    string? OrgId,
    string? OrgName,
    IReadOnlyList<PublicOidcProviderDto> OidcProviders,
    IReadOnlyList<PublicSamlProviderDto>? SamlProviders = null);

public sealed record BootstrapOrganizationRequest(
    string OrgName,
    string UserId,
    string Email,
    string DisplayName,
    string Password,
    string? OrgId = null);

public sealed record LoginRequest(
    string Identifier, // Email or UserId (case-insensitive)
    string Password);

public sealed record VerifyTwoFactorLoginRequest(
    string MfaChallengeToken,
    string Code); // 6-digit TOTP code or single-use recovery code

public sealed record AuthenticatedUserDto(
    string UserId,
    string OrgId,
    string OrgName,
    string Email,
    string DisplayName,
    string Role, // "Admin" | "Developer"
    string AuthProvider, // "local" or OIDC providerId
    bool TotpEnabled,
    bool MustChangePassword,
    IReadOnlyList<string> AssignedAppIds,
    IReadOnlyList<string> AssignedAccessPolicyIds,
    AppKeyPolicyDto? EffectiveAccessPolicy);

public sealed record LoginResponse(
    bool Authenticated,
    bool MfaRequired,
    string? MfaChallengeToken,
    string? AccessToken,
    AuthenticatedUserDto? User);

public sealed record ChangePasswordRequest(
    string CurrentPassword,
    string NewPassword);

public sealed record EnrollTwoFactorResponse(
    string ManualEntryKey,
    string FormattedManualKey,
    string OtpAuthUri,
    string Issuer,
    string AccountLabel);

public sealed record ConfirmTwoFactorRequest(
    string Code);

public sealed record ConfirmTwoFactorResponse(
    bool Enabled,
    IReadOnlyList<string> RecoveryCodes,
    string Notice = "Store these single-use recovery codes securely. They will only be shown once.");

public sealed record DisableTwoFactorRequest(
    string CurrentPassword,
    string Code);

// ============================================================================
// Organization, User Management & Sentinel Access Policies (Admin-Only)
// ============================================================================
public sealed record OrganizationSummaryDto(
    string OrgId,
    string DisplayName,
    bool RequireMfaForAdmins,
    int TotalUsers,
    int AdminCount,
    int DeveloperCount,
    int AccessPolicyCount,
    int OidcProviderCount,
    DateTimeOffset CreatedAtUtc);

public sealed record OrgUserDto(
    string UserId,
    string OrgId,
    string Email,
    string DisplayName,
    string Role, // "Admin" | "Developer"
    string Status, // "Active" | "Disabled"
    string AuthProvider,
    bool TotpEnabled,
    IReadOnlyList<string> AssignedAppIds,
    IReadOnlyList<string> AssignedAccessPolicyIds,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

public sealed record CreateOrgUserRequest(
    string UserId,
    string Email,
    string DisplayName,
    string Role, // "Admin" | "Developer"
    string? Password = null, // Required for local users; optional for pre-provisioned federated users
    string AuthProvider = "local",
    IReadOnlyList<string>? AssignedAppIds = null,
    IReadOnlyList<string>? AssignedAccessPolicyIds = null);

public sealed record UpdateOrgUserRequest(
    string? DisplayName = null,
    string? Role = null,
    string? Status = null,
    IReadOnlyList<string>? AssignedAppIds = null,
    IReadOnlyList<string>? AssignedAccessPolicyIds = null);

public sealed record SentinelAccessPolicyDto(
    string AccessPolicyId,
    string OrgId,
    string DisplayName,
    string? Description,
    AppKeyPolicyDto Policy,
    bool IsSystemDefault,
    int AssignedDeveloperCount,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record UpsertSentinelAccessPolicyRequest(
    string AccessPolicyId,
    string DisplayName,
    string? Description,
    AppKeyPolicyDto Policy);

// ============================================================================
// Federated OIDC / OAuth Identity Providers (Okta, Azure B2C, Cognito, etc.)
// ============================================================================
public sealed record OidcGroupMappingDto(
    string Role, // "Admin" | "Developer"
    IReadOnlyList<string>? AssignedAppIds = null,
    IReadOnlyList<string>? AssignedAccessPolicyIds = null);

public sealed record OidcProviderDto(
    string ProviderId,
    string OrgId,
    string DisplayName,
    string ProviderType, // "Okta" | "AzureB2C" | "EntraId" | "AwsCognito" | "Auth0" | "GenericOidc"
    string IssuerUrl,
    string ClientId,
    bool HasClientSecret,
    string Scopes,
    bool Enabled,
    bool AutoProvisionUsers,
    IReadOnlyList<string> DefaultAppIds,
    IReadOnlyList<string> DefaultAccessPolicyIds,
    string? GroupClaimName,
    IReadOnlyDictionary<string, OidcGroupMappingDto>? GroupMappings,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record UpsertOidcProviderRequest(
    string ProviderId,
    string DisplayName,
    string ProviderType,
    string IssuerUrl,
    string ClientId,
    string? ClientSecret = null,
    string Scopes = "openid profile email",
    bool Enabled = true,
    bool AutoProvisionUsers = false,
    IReadOnlyList<string>? DefaultAppIds = null,
    IReadOnlyList<string>? DefaultAccessPolicyIds = null,
    string? GroupClaimName = null,
    IReadOnlyDictionary<string, OidcGroupMappingDto>? GroupMappings = null);

// ============================================================================
// Federated SAML 2.0 Provider DTOs
// ============================================================================
public sealed record SamlProviderDto(
    string ProviderId,
    string OrgId,
    string DisplayName,
    string ProviderType, // "OktaSaml" | "EntraSaml" | "AdfsSaml" | "PingSaml" | "GenericSaml"
    string IdpEntityId,
    string SsoUrl,
    bool HasCertificate,
    string? SpEntityId,
    bool Enabled,
    bool AutoProvisionUsers,
    IReadOnlyList<string> DefaultAppIds,
    IReadOnlyList<string> DefaultAccessPolicyIds,
    string EmailAttribute,
    string DisplayNameAttribute,
    string? GroupsAttribute,
    IReadOnlyDictionary<string, OidcGroupMappingDto>? GroupMappings,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record UpsertSamlProviderRequest(
    string ProviderId,
    string DisplayName,
    string ProviderType,
    string IdpEntityId,
    string SsoUrl,
    string? IdpCertificatePem = null,
    string? SpEntityId = null,
    bool Enabled = true,
    bool AutoProvisionUsers = false,
    IReadOnlyList<string>? DefaultAppIds = null,
    IReadOnlyList<string>? DefaultAccessPolicyIds = null,
    string EmailAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    string DisplayNameAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    string? GroupsAttribute = "groups",
    IReadOnlyDictionary<string, OidcGroupMappingDto>? GroupMappings = null);
