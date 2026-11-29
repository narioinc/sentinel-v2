using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Application.Services;

public sealed class PrincipalManagementService(
    IAuthzStore store,
    IPolicySyncNotifier syncNotifier,
    TimeProvider timeProvider)
{
    private const int MinTempRoleMinutes = 1;
    private const int MaxTempRoleMinutes = 72 * 60; // 72 hours max JIT elevation window

    public async Task<SyncEntitiesResponse> SyncEntitiesAsync(
        string appId,
        SyncEntitiesRequest request,
        CancellationToken ct = default)
    {
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var scope = AuthzScopes.NormalizeTenantScope(request.TenantId);
        var watermark = await store.UpsertEntitiesAsync(appId, request.Entities, ct, scope);
        foreach (var entity in request.Entities)
        {
            await syncNotifier.PublishEntityInvalidatedAsync(appId, entity.Type, entity.Id, ct, scope);
        }

        return new SyncEntitiesResponse(request.Entities.Count, watermark, scope);
    }

    public async Task<ServicePrincipalDto> RegisterServicePrincipalAsync(
        string appId,
        RegisterServicePrincipalRequest request,
        string actor,
        CancellationToken ct = default)
    {
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        if (string.IsNullOrWhiteSpace(request.PrincipalType) || string.IsNullOrWhiteSpace(request.PrincipalId))
            throw new AuthzValidationException("Both 'principalType' and 'principalId' are required.");

        var scope = AuthzScopes.NormalizeTenantScope(request.TenantId);
        var now = timeProvider.GetUtcNow();
        var attrs = request.Attributes ?? new Dictionary<string, object?>();
        await store.UpsertEntitiesAsync(
            appId,
            [new EntityInputDto(request.PrincipalType, request.PrincipalId, Parents: [], Attributes: attrs)],
            ct,
            scope);

        if (!string.IsNullOrWhiteSpace(request.OAuthClientId))
        {
            await store.UpsertM2mClientAsync(
                targetAppId: appId,
                oauthClientId: request.OAuthClientId.Trim(),
                principalType: request.PrincipalType,
                principalId: request.PrincipalId,
                ct: ct);
        }

        var assignedRoles = request.AssignedRoles ?? [];
        foreach (var roleId in assignedRoles.Distinct(StringComparer.Ordinal))
        {
            var grant = new PrincipalRoleGrant(
                GrantId: $"grt_{Guid.NewGuid():N}"[..16],
                AppId: appId,
                PrincipalType: request.PrincipalType,
                PrincipalId: request.PrincipalId,
                RoleId: roleId,
                GrantType: "Permanent",
                Status: "Active",
                ValidFromUtc: now,
                ExpiresAtUtc: null,
                Reason: "Service Principal registration role binding",
                GrantedBy: actor,
                UpdatedAtUtc: now,
                TenantId: scope);

            await store.CreateRoleGrantAsync(grant, ct);
        }

        await syncNotifier.PublishEntityInvalidatedAsync(appId, request.PrincipalType, request.PrincipalId, ct, scope);

        return new ServicePrincipalDto(
            AppId: appId,
            PrincipalType: request.PrincipalType,
            PrincipalId: request.PrincipalId,
            OAuthClientId: request.OAuthClientId,
            AssignedRoles: assignedRoles,
            Attributes: attrs,
            CreatedAtUtc: now,
            TenantScope: scope);
    }

    public async Task<RoleGrantDto> GrantPermanentRoleAsync(
        string appId,
        string principalType,
        string principalId,
        GrantRoleRequest request,
        string actor,
        CancellationToken ct = default)
    {
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        var scope = AuthzScopes.NormalizeTenantScope(request.TenantId);
        var now = timeProvider.GetUtcNow();
        var grant = new PrincipalRoleGrant(
            GrantId: $"grt_{Guid.NewGuid():N}"[..16],
            AppId: appId,
            PrincipalType: principalType,
            PrincipalId: principalId,
            RoleId: request.RoleId,
            GrantType: "Permanent",
            Status: "Active",
            ValidFromUtc: now,
            ExpiresAtUtc: null,
            Reason: request.Reason,
            GrantedBy: actor,
            UpdatedAtUtc: now,
            TenantId: scope);

        var created = await store.CreateRoleGrantAsync(grant, ct);
        await syncNotifier.PublishEntityInvalidatedAsync(appId, principalType, principalId, ct, scope);
        return ToDto(created, now);
    }

    public async Task<RoleGrantDto> GrantTemporaryRoleAsync(
        string appId,
        string principalType,
        string principalId,
        GrantTemporaryRoleRequest request,
        string actor,
        CancellationToken ct = default)
    {
        _ = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        if (string.IsNullOrWhiteSpace(request.RoleId))
            throw new AuthzValidationException("A valid 'roleId' is required.");

        if (request.DurationMinutes is < MinTempRoleMinutes or > MaxTempRoleMinutes)
            throw new AuthzValidationException(
                $"Temporary role 'durationMinutes' must be between {MinTempRoleMinutes} and {MaxTempRoleMinutes} minutes.");

        if (string.IsNullOrWhiteSpace(request.Reason))
            throw new AuthzValidationException("A justification 'reason' is required when granting temporary roles.");

        var scope = AuthzScopes.NormalizeTenantScope(request.TenantId);
        var now = timeProvider.GetUtcNow();
        var expiresAt = now.AddMinutes(request.DurationMinutes);

        var grant = new PrincipalRoleGrant(
            GrantId: $"grt_{Guid.NewGuid():N}"[..16],
            AppId: appId,
            PrincipalType: principalType,
            PrincipalId: principalId,
            RoleId: request.RoleId.Trim(),
            GrantType: "Temporary",
            Status: "Active",
            ValidFromUtc: now,
            ExpiresAtUtc: expiresAt,
            Reason: request.Reason.Trim(),
            GrantedBy: actor,
            UpdatedAtUtc: now,
            TenantId: scope);

        var created = await store.CreateRoleGrantAsync(grant, ct);
        await syncNotifier.PublishEntityInvalidatedAsync(appId, principalType, principalId, ct, scope);
        return ToDto(created, now);
    }

    public async Task<bool> RevokeRoleGrantAsync(
        string appId,
        string principalType,
        string principalId,
        string grantId,
        CancellationToken ct = default)
    {
        var revoked = await store.RevokeRoleGrantAsync(appId, grantId, ct);
        if (revoked)
            await syncNotifier.PublishEntityInvalidatedAsync(appId, principalType, principalId, ct);
        return revoked;
    }

    public async Task<IReadOnlyList<RoleGrantDto>> ListAppRoleGrantsAsync(string appId, CancellationToken ct = default, string? tenantId = null)
    {
        var now = timeProvider.GetUtcNow();
        var grants = await store.ListAppRoleGrantsAsync(appId, ct, tenantId);
        return grants.Select(g => ToDto(g, now)).ToList();
    }

    private static RoleGrantDto ToDto(PrincipalRoleGrant g, DateTimeOffset now)
    {
        var effectiveStatus = g.Status == "Active" && g.ExpiresAtUtc is { } exp && exp <= now
            ? "Expired"
            : g.Status;

        double? remainingSeconds = effectiveStatus == "Active" && g.ExpiresAtUtc is { } exp2
            ? Math.Max(0, (exp2 - now).TotalSeconds)
            : null;

        return new RoleGrantDto(
            g.GrantId,
            g.AppId,
            g.PrincipalType,
            g.PrincipalId,
            g.RoleId,
            g.GrantType,
            effectiveStatus,
            g.ValidFromUtc,
            g.ExpiresAtUtc,
            remainingSeconds,
            g.Reason,
            g.GrantedBy,
            g.UpdatedAtUtc,
            g.TenantId);
    }
}
