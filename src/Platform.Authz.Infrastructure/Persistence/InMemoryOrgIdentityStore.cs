using System.Collections.Concurrent;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Infrastructure.Persistence;

public sealed class InMemoryOrgIdentityStore : IOrgIdentityStore
{
    private readonly ConcurrentDictionary<string, SentinelOrganization> _orgs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SentinelUser> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<string>> _userApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<string>> _userPolicies = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SentinelAccessPolicyRecord> _accessPolicies = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SentinelOidcProviderRecord> _oidcProviders = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SentinelSamlProviderRecord> _samlProviders = new(StringComparer.OrdinalIgnoreCase);

    public Task<SentinelOrganization?> GetPrimaryOrganizationAsync(CancellationToken ct = default) =>
        Task.FromResult(_orgs.Values.OrderBy(o => o.CreatedAtUtc).FirstOrDefault());

    public Task<SentinelOrganization?> GetOrganizationAsync(string orgId, CancellationToken ct = default) =>
        Task.FromResult(_orgs.TryGetValue(orgId, out var o) ? o : null);

    public Task UpsertOrganizationAsync(SentinelOrganization org, CancellationToken ct = default)
    {
        _orgs[org.OrgId] = org;
        return Task.CompletedTask;
    }

    public Task<SentinelUser?> GetUserByIdAsync(string userId, CancellationToken ct = default) =>
        Task.FromResult(_users.TryGetValue(userId, out var u) ? u : null);

    public Task<SentinelUser?> GetUserByIdentifierAsync(string emailOrUserId, CancellationToken ct = default)
    {
        var key = emailOrUserId.Trim();
        if (_users.TryGetValue(key, out var byId)) return Task.FromResult<SentinelUser?>(byId);
        var byEmail = _users.Values.FirstOrDefault(u => string.Equals(u.Email, key, StringComparison.OrdinalIgnoreCase));
        return Task.FromResult(byEmail);
    }

    public Task<SentinelUser?> GetUserByExternalSubjectAsync(string providerId, string externalSubject, CancellationToken ct = default)
    {
        var match = _users.Values.FirstOrDefault(u =>
            string.Equals(u.AuthProvider, providerId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(u.ExternalSubject, externalSubject, StringComparison.Ordinal));
        return Task.FromResult(match);
    }

    public Task<IReadOnlyList<SentinelUser>> ListUsersAsync(string orgId, CancellationToken ct = default)
    {
        IReadOnlyList<SentinelUser> list = _users.Values
            .Where(u => string.Equals(u.OrgId, orgId, StringComparison.Ordinal))
            .OrderBy(u => u.CreatedAtUtc)
            .ToList();
        return Task.FromResult(list);
    }

    public Task UpsertUserAsync(SentinelUser user, CancellationToken ct = default)
    {
        _users[user.UserId] = user;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<string>> GetUserAppIdsAsync(string userId, CancellationToken ct = default)
    {
        IReadOnlyList<string> list = _userApps.TryGetValue(userId, out var apps) ? apps.ToList() : [];
        return Task.FromResult(list);
    }

    public Task SetUserAppIdsAsync(string userId, IReadOnlyList<string> appIds, string assignedBy, CancellationToken ct = default)
    {
        _userApps[userId] = appIds.Distinct(StringComparer.Ordinal).ToList();
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<string>> GetUserAccessPolicyIdsAsync(string userId, CancellationToken ct = default)
    {
        IReadOnlyList<string> list = _userPolicies.TryGetValue(userId, out var pols) ? pols.ToList() : [];
        return Task.FromResult(list);
    }

    public Task SetUserAccessPolicyIdsAsync(string userId, IReadOnlyList<string> accessPolicyIds, string assignedBy, CancellationToken ct = default)
    {
        _userPolicies[userId] = accessPolicyIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return Task.CompletedTask;
    }

    public Task<int> CountUsersWithAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default)
    {
        var count = _userPolicies.Values.Count(list => list.Contains(accessPolicyId, StringComparer.OrdinalIgnoreCase));
        return Task.FromResult(count);
    }

    public Task<SentinelAccessPolicyRecord?> GetAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default) =>
        Task.FromResult(_accessPolicies.TryGetValue(accessPolicyId, out var p) ? p : null);

    public Task<IReadOnlyList<SentinelAccessPolicyRecord>> ListAccessPoliciesAsync(string orgId, CancellationToken ct = default)
    {
        IReadOnlyList<SentinelAccessPolicyRecord> list = _accessPolicies.Values
            .Where(p => string.Equals(p.OrgId, orgId, StringComparison.Ordinal))
            .OrderByDescending(p => p.IsSystemDefault)
            .ThenBy(p => p.DisplayName)
            .ToList();
        return Task.FromResult(list);
    }

    public Task UpsertAccessPolicyAsync(SentinelAccessPolicyRecord policy, CancellationToken ct = default)
    {
        _accessPolicies[policy.AccessPolicyId] = policy;
        return Task.CompletedTask;
    }

    public Task<bool> DeleteAccessPolicyAsync(string accessPolicyId, CancellationToken ct = default) =>
        Task.FromResult(_accessPolicies.TryRemove(accessPolicyId, out _));

    public Task<SentinelOidcProviderRecord?> GetOidcProviderAsync(string providerId, CancellationToken ct = default) =>
        Task.FromResult(_oidcProviders.TryGetValue(providerId, out var p) ? p : null);

    public Task<IReadOnlyList<SentinelOidcProviderRecord>> ListOidcProvidersAsync(string orgId, CancellationToken ct = default)
    {
        IReadOnlyList<SentinelOidcProviderRecord> list = _oidcProviders.Values
            .Where(p => string.Equals(p.OrgId, orgId, StringComparison.Ordinal))
            .OrderBy(p => p.DisplayName)
            .ToList();
        return Task.FromResult(list);
    }

    public Task UpsertOidcProviderAsync(SentinelOidcProviderRecord provider, CancellationToken ct = default)
    {
        _oidcProviders[provider.ProviderId] = provider;
        return Task.CompletedTask;
    }

    public Task<bool> DeleteOidcProviderAsync(string providerId, CancellationToken ct = default) =>
        Task.FromResult(_oidcProviders.TryRemove(providerId, out _));

    public Task<SentinelSamlProviderRecord?> GetSamlProviderAsync(string providerId, CancellationToken ct = default) =>
        Task.FromResult(_samlProviders.TryGetValue(providerId, out var p) ? p : null);

    public Task<IReadOnlyList<SentinelSamlProviderRecord>> ListSamlProvidersAsync(string orgId, CancellationToken ct = default)
    {
        IReadOnlyList<SentinelSamlProviderRecord> list = _samlProviders.Values
            .Where(p => string.Equals(p.OrgId, orgId, StringComparison.Ordinal))
            .OrderBy(p => p.DisplayName)
            .ToList();
        return Task.FromResult(list);
    }

    public Task UpsertSamlProviderAsync(SentinelSamlProviderRecord provider, CancellationToken ct = default)
    {
        _samlProviders[provider.ProviderId] = provider;
        return Task.CompletedTask;
    }

    public Task<bool> DeleteSamlProviderAsync(string providerId, CancellationToken ct = default) =>
        Task.FromResult(_samlProviders.TryRemove(providerId, out _));
}
