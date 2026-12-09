using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Domain.Abstractions;

/// <summary>
/// Persistence contract for Sentinel Organizations, Admin/Developer users,
/// reusable Admin-managed Sentinel Access Policies, app scopes, and Federated OIDC providers.
/// </summary>
public interface IOrgIdentityStore
{
    // Organizations
    Task<SentinelOrganization?> GetPrimaryOrganizationAsync(CancellationToken ct = default);
    Task<SentinelOrganization?> GetOrganizationAsync(string orgId, CancellationToken ct = default);
    Task UpsertOrganizationAsync(SentinelOrganization org, CancellationToken ct = default);

    // Users
    Task<SentinelUser?> GetUserByIdAsync(string userId, CancellationToken ct = default);
    Task<SentinelUser?> GetUserByIdentifierAsync(string emailOrUserId, CancellationToken ct = default);
    Task<SentinelUser?> GetUserByExternalSubjectAsync(string providerId, string externalSubject, CancellationToken ct = default);
    Task<IReadOnlyList<SentinelUser>> ListUsersAsync(string orgId, CancellationToken ct = default);
    Task UpsertUserAsync(SentinelUser user, CancellationToken ct = default);

    // User App Scopes & Access Policy Assignments
    Task<IReadOnlyList<string>> GetUserAppIdsAsync(string userId, CancellationToken ct = default);
    Task SetUserAppIdsAsync(string userId, IReadOnlyList<string> appIds, string assignedBy, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetUserAccessPolicyIdsAsync(string userId, CancellationToken ct = default);
    Task SetUserAccessPolicyIdsAsync(string userId, IReadOnlyList<string> accessPolicyIds, string assignedBy, CancellationToken ct = default);
    Task<int> CountUsersWithAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default);

    // Org-Managed Sentinel Access Policies
    Task<SentinelAccessPolicyRecord?> GetAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default);
    Task<IReadOnlyList<SentinelAccessPolicyRecord>> ListAccessPoliciesAsync(string orgId, CancellationToken ct = default);
    Task UpsertAccessPolicyAsync(SentinelAccessPolicyRecord policy, CancellationToken ct = default);
    Task<bool> DeleteAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default);

    // Federated OIDC Providers
    Task<SentinelOidcProviderRecord?> GetOidcProviderAsync(string providerId, CancellationToken ct = default);
    Task<IReadOnlyList<SentinelOidcProviderRecord>> ListOidcProvidersAsync(string orgId, CancellationToken ct = default);
    Task UpsertOidcProviderAsync(SentinelOidcProviderRecord provider, CancellationToken ct = default);
    Task<bool> DeleteOidcProviderAsync(string providerId, CancellationToken ct = default);

    // Federated SAML 2.0 Providers
    Task<SentinelSamlProviderRecord?> GetSamlProviderAsync(string providerId, CancellationToken ct = default);
    Task<IReadOnlyList<SentinelSamlProviderRecord>> ListSamlProvidersAsync(string orgId, CancellationToken ct = default);
    Task UpsertSamlProviderAsync(SentinelSamlProviderRecord provider, CancellationToken ct = default);
    Task<bool> DeleteSamlProviderAsync(string providerId, CancellationToken ct = default);
}
