using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Enterprise.Governance;

/// <summary>
/// Enterprise Governance, Audit Integrity & SCIM 2.0 Provisioning Service.
/// Strictly additive over existing IAuthzStore & IAuthorizationEngine contracts.
/// </summary>
public sealed class EnterpriseGovernanceService(
    IAuthzStore store,
    IAuthorizationEngine engine,
    PolicyLifecycleService lifecycle,
    IPolicySyncNotifier notifier,
    ISentinelEditionInfo editionInfo) : IPolicyGovernanceService
{
    private void EnsureFeature(string feature)
    {
        if (!editionInfo.IsFeatureEnabled(feature))
            throw new EnterpriseFeatureUnavailableException(feature);
    }
    private const string ScimUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    private const string ScimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
    private const string ScimListSchema = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    // =========================================================================
    // 1. "What-If" Historical Audit Replay
    // =========================================================================
    public async Task<PolicyReplayResultDto> ReplayHistoricalAuditAsync(
        string appId,
        string policyId,
        long candidateVersion,
        PolicyReplayRequest request,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.audit_replay");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", policyId);
        activity?.SetTag("sentinel.policy_version", candidateVersion);
        EnsureFeature(SentinelFeatures.AuditReplay);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        var bundle = await store.GetPolicyVersionAsync(appId, candidateVersion, ct, effectivePolicyId)
            ?? throw new KeyNotFoundException($"Policy '{effectivePolicyId}' version v{candidateVersion} not found for app '{appId}'.");

        var sampleSize = Math.Clamp(request.SampleSize ?? 100, 1, 500);
        var audit = await store.QueryAuditTrailAsync(
            appId: appId,
            category: "PolicyEvaluation",
            outcome: null,
            search: null,
            limit: sampleSize,
            ct: ct,
            tenantId: request.TenantId);

        int evaluated = 0, unchanged = 0, allowToDeny = 0, denyToAllow = 0, skipped = 0;
        var diffs = new List<PolicyReplayDiffItemDto>();

        foreach (var ev in audit.Events)
        {
            if (string.IsNullOrWhiteSpace(ev.ActorOrPrincipal)
                || string.IsNullOrWhiteSpace(ev.Action)
                || string.IsNullOrWhiteSpace(ev.Resource))
            {
                skipped++;
                continue;
            }

            if (!TrySplitEntityRef(ev.ActorOrPrincipal, out var pType, out var pId)
                || !TrySplitEntityRef(ev.Resource, out var rType, out var rId))
            {
                skipped++;
                continue;
            }

            try
            {
                var explain = await engine.ExplainDecisionAsync(
                    appId,
                    new ExplainRequest(
                        Principal: new PrincipalCheckInputDto(pType, pId),
                        Action: StripActionPrefix(ev.Action),
                        Resource: new ResourceCheckInputDto(rType, rId),
                        IncludeUnmatchedPolicies: false,
                        TargetPolicyVersion: bundle.Version,
                        TenantId: ev.TenantId,
                        PolicyId: effectivePolicyId),
                    ct);

                evaluated++;
                var candidateOutcome = explain.Allowed ? "Allow" : "Deny";
                var historicalOutcome = ev.Outcome;

                if (string.Equals(historicalOutcome, candidateOutcome, StringComparison.OrdinalIgnoreCase))
                {
                    unchanged++;
                }
                else
                {
                    if (string.Equals(historicalOutcome, "Allow", StringComparison.OrdinalIgnoreCase) && !explain.Allowed)
                        allowToDeny++;
                    else if (string.Equals(historicalOutcome, "Deny", StringComparison.OrdinalIgnoreCase) && explain.Allowed)
                        denyToAllow++;

                    if (diffs.Count < 100)
                    {
                        diffs.Add(new PolicyReplayDiffItemDto(
                            EventId: ev.EventId,
                            TimestampUtc: ev.TimestampUtc,
                            Principal: ev.ActorOrPrincipal,
                            Action: ev.Action,
                            Resource: ev.Resource,
                            HistoricalOutcome: historicalOutcome,
                            CandidateOutcome: candidateOutcome,
                            DeterminingPolicies: explain.DeterminingPolicies));
                    }
                }
            }
            catch
            {
                skipped++;
            }
        }

        return new PolicyReplayResultDto(
            AppId: appId,
            PolicyId: effectivePolicyId,
            CandidateVersion: candidateVersion,
            TotalEvaluated: evaluated,
            UnchangedCount: unchanged,
            AllowToDenyCount: allowToDeny,
            DenyToAllowCount: denyToAllow,
            SkippedOrErrorCount: skipped,
            Diffs: diffs);
    }

    // =========================================================================
    // 2. Optional 4-Eyes Policy Approval Workflow & Governance Settings
    // =========================================================================
    public async Task<AppGovernanceSettingsDto> GetGovernanceSettingsAsync(
        string appId,
        CancellationToken ct = default)
    {
        var key = $"governance/settings/{appId}";
        var env = await store.ReadSecretAsync(key, ct);
        if (env is not null && env.Metadata.TryGetValue("payload", out var json))
        {
            var dto = JsonSerializer.Deserialize<AppGovernanceSettingsDto>(json, JsonOpts);
            if (dto is not null)
                return dto;
        }
        return new AppGovernanceSettingsDto(appId, RequireFourEyesApproval: false);
    }

    public async Task<AppGovernanceSettingsDto> UpdateGovernanceSettingsAsync(
        string appId,
        UpdateAppGovernanceSettingsRequest request,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.FourEyesApproval);
        var dto = new AppGovernanceSettingsDto(
            AppId: appId,
            RequireFourEyesApproval: request.RequireFourEyesApproval,
            UpdatedBy: actor,
            UpdatedAtUtc: DateTimeOffset.UtcNow);

        var key = $"governance/settings/{appId}";
        var json = JsonSerializer.Serialize(dto, JsonOpts);
        await store.WriteSecretAsync(key, new SecretEnvelope(
            KeyPath: key,
            SecretHash: Sha256Hex(json),
            Metadata: new Dictionary<string, string> { ["payload"] = json },
            CreatedAtUtc: dto.UpdatedAtUtc!.Value,
            ExpiresAtUtc: dto.UpdatedAtUtc!.Value.AddYears(10)), ct);

        return dto;
    }

    public async Task<PolicyApprovalRequestDto> SubmitApprovalRequestAsync(
        string appId,
        string policyId,
        long targetVersion,
        CreatePolicyApprovalRequest request,
        string requestedBy,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.four_eyes.submit");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", policyId);
        activity?.SetTag("sentinel.policy_version", targetVersion);
        activity?.SetTag("sentinel.actor", requestedBy);
        EnsureFeature(SentinelFeatures.FourEyesApproval);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        _ = await store.GetPolicyVersionAsync(appId, targetVersion, ct, effectivePolicyId)
            ?? throw new KeyNotFoundException($"Policy '{effectivePolicyId}' version v{targetVersion} not found for app '{appId}'.");

        PolicyReplayResultDto? impact = null;
        if (request.IncludeReplayImpact)
        {
            impact = await ReplayHistoricalAuditAsync(
                appId,
                effectivePolicyId,
                targetVersion,
                new PolicyReplayRequest(request.ReplaySampleSize ?? 100),
                ct);
        }

        var approvalId = $"apr_{Guid.NewGuid():N}"[..16];
        var dto = new PolicyApprovalRequestDto(
            ApprovalId: approvalId,
            AppId: appId,
            PolicyId: effectivePolicyId,
            TargetVersion: targetVersion,
            Status: "Pending",
            RequestedBy: requestedBy,
            RequestedAtUtc: DateTimeOffset.UtcNow,
            Reason: request.Reason,
            ReviewedBy: null,
            ReviewedAtUtc: null,
            ReviewComment: null,
            ReplayImpact: impact);

        await SaveApprovalDtoAsync(dto, ct);
        return dto;
    }

    public async Task<IReadOnlyList<PolicyApprovalRequestDto>> ListApprovalRequestsAsync(
        string appId,
        CancellationToken ct = default)
    {
        var prefix = ApprovalPrefix(appId);
        var envelopes = await store.ListSecretsAsync(prefix, ct);
        var list = new List<PolicyApprovalRequestDto>();
        foreach (var env in envelopes)
        {
            if (env.Metadata.TryGetValue("payload", out var json))
            {
                var dto = JsonSerializer.Deserialize<PolicyApprovalRequestDto>(json, JsonOpts);
                if (dto is not null)
                    list.Add(dto);
            }
        }
        return list.OrderByDescending(x => x.RequestedAtUtc).ToList();
    }

    public async Task<PolicyApprovalRequestDto> ApproveRequestAsync(
        string appId,
        string approvalId,
        string reviewer,
        ReviewPolicyApprovalRequest request,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.four_eyes.approve");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.ee.approval_id", approvalId);
        activity?.SetTag("sentinel.actor", reviewer);
        EnsureFeature(SentinelFeatures.FourEyesApproval);
        var existing = await GetApprovalDtoAsync(appId, approvalId, ct)
            ?? throw new KeyNotFoundException($"Approval request '{approvalId}' not found for app '{appId}'.");

        if (!string.Equals(existing.Status, "Pending", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Approval request '{approvalId}' is already '{existing.Status}'.");

        // Strict 4-Eyes Separation of Duties enforcement
        if (string.Equals(existing.RequestedBy, reviewer, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(
                $"4-eyes approval violation: requester '{existing.RequestedBy}' cannot approve their own policy promotion.");

        ActivateVersionResponse? activation = null;
        if (request.AutoActivate)
        {
            var reason = string.IsNullOrWhiteSpace(request.Comment)
                ? $"4-eyes approved by {reviewer} (request {approvalId})"
                : $"4-eyes approved by {reviewer}: {request.Comment}";
            activation = await lifecycle.ActivateExistingVersionAsync(
                appId,
                existing.TargetVersion,
                new ActivateVersionRequest(reason),
                reviewer,
                ct,
                existing.PolicyId);
        }

        var updated = existing with
        {
            Status = "Approved",
            ReviewedBy = reviewer,
            ReviewedAtUtc = DateTimeOffset.UtcNow,
            ReviewComment = request.Comment,
            ActivationResult = activation,
        };

        await SaveApprovalDtoAsync(updated, ct);
        return updated;
    }

    public async Task<PolicyApprovalRequestDto> RejectRequestAsync(
        string appId,
        string approvalId,
        string reviewer,
        ReviewPolicyApprovalRequest request,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.four_eyes.reject");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.ee.approval_id", approvalId);
        activity?.SetTag("sentinel.actor", reviewer);
        EnsureFeature(SentinelFeatures.FourEyesApproval);
        var existing = await GetApprovalDtoAsync(appId, approvalId, ct)
            ?? throw new KeyNotFoundException($"Approval request '{approvalId}' not found for app '{appId}'.");

        if (!string.Equals(existing.Status, "Pending", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Approval request '{approvalId}' is already '{existing.Status}'.");

        var updated = existing with
        {
            Status = "Rejected",
            ReviewedBy = reviewer,
            ReviewedAtUtc = DateTimeOffset.UtcNow,
            ReviewComment = request.Comment,
        };

        await SaveApprovalDtoAsync(updated, ct);
        return updated;
    }

    // =========================================================================
    // 3. Tamper-Evident Audit Hash Chain & SIEM Export (NDJSON / CSV)
    // =========================================================================
    public async Task<(IReadOnlyList<ChainedAuditEventDto> Chained, AuditChainVerificationDto Verification)>
        BuildAndVerifyAuditChainAsync(string appId, int limit = 500, bool persistCheckpoint = true, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.AuditHashChain);
        var audit = await store.QueryAuditTrailAsync(appId: appId, limit: Math.Clamp(limit, 1, 2000), ct: ct);
        // Order chronologically ascending so hash chain builds forward in time deterministically
        var ordered = audit.Events.OrderBy(e => e.TimestampUtc).ThenBy(e => e.EventId, StringComparer.Ordinal).ToList();

        const string genesis = "0000000000000000000000000000000000000000000000000000000000000000";
        var prevHash = genesis;
        var chained = new List<ChainedAuditEventDto>(ordered.Count);

        foreach (var ev in ordered)
        {
            var canonical = $"{prevHash}|{ev.EventId}|{ev.TimestampUtc:O}|{ev.AppId}|{ev.Category}|{ev.EventType}|{ev.ActorOrPrincipal}|{ev.Action}|{ev.Resource}|{ev.PolicyVersion}|{ev.Outcome}|{ev.TenantId}";
            var recordHash = Sha256Hex(canonical);
            chained.Add(new ChainedAuditEventDto(
                EventId: ev.EventId,
                TimestampUtc: ev.TimestampUtc,
                AppId: ev.AppId,
                Category: ev.Category,
                EventType: ev.EventType,
                ActorOrPrincipal: ev.ActorOrPrincipal,
                Action: ev.Action,
                Resource: ev.Resource,
                PolicyVersion: ev.PolicyVersion,
                Outcome: ev.Outcome,
                Summary: ev.Summary,
                PrevHash: prevHash,
                RecordHash: recordHash,
                TenantId: ev.TenantId,
                PolicyId: ev.PolicyId));
            prevHash = recordHash;
        }

        // Verify against previous checkpoint if one exists
        var cpKey = $"governance/audit-checkpoints/{appId}";
        var existingCp = await store.ReadSecretAsync(cpKey, ct);
        string? prevCpHash = null;
        bool checkpointMatched = true;
        string detail = chained.Count == 0
            ? "No audit events recorded yet."
            : $"Verified {chained.Count} chronologically chained audit events.";

        if (existingCp is not null
            && existingCp.Metadata.TryGetValue("lastEventId", out var cpEventId)
            && existingCp.Metadata.TryGetValue("lastHash", out var cpHash))
        {
            prevCpHash = cpHash;
            var matchedEv = chained.FirstOrDefault(c => c.EventId == cpEventId);
            if (matchedEv is not null && !string.Equals(matchedEv.RecordHash, cpHash, StringComparison.Ordinal))
            {
                checkpointMatched = false;
                detail = $"TAMPER DETECTED: checkpoint event '{cpEventId}' hash mismatch (expected {cpHash[..12]}..., computed {matchedEv.RecordHash[..12]}...).";
            }
        }

        if (persistCheckpoint && chained.Count > 0 && checkpointMatched)
        {
            var last = chained[^1];
            await store.WriteSecretAsync(cpKey, new SecretEnvelope(
                KeyPath: cpKey,
                SecretHash: last.RecordHash,
                Metadata: new Dictionary<string, string>
                {
                    ["lastEventId"] = last.EventId,
                    ["lastHash"] = last.RecordHash,
                    ["count"] = chained.Count.ToString(),
                },
                CreatedAtUtc: DateTimeOffset.UtcNow,
                ExpiresAtUtc: DateTimeOffset.UtcNow.AddYears(10)), ct);
        }

        var verification = new AuditChainVerificationDto(
            AppId: appId,
            Verified: checkpointMatched,
            TotalEventsChained: chained.Count,
            ChainRootHash: prevHash,
            PreviousCheckpointHash: prevCpHash,
            CheckpointMatched: checkpointMatched,
            VerifiedAtUtc: DateTimeOffset.UtcNow,
            Detail: detail);

        return (chained, verification);
    }

    public string FormatAuditAsNdjson(IReadOnlyList<ChainedAuditEventDto> events) =>
        FormatAuditAsNdjsonStatic(events);

    public string FormatAuditAsCsv(IReadOnlyList<ChainedAuditEventDto> events) =>
        FormatAuditAsCsvStatic(events);

    public static string FormatAuditAsNdjsonStatic(IReadOnlyList<ChainedAuditEventDto> events)
    {
        var sb = new StringBuilder();
        foreach (var ev in events)
        {
            sb.AppendLine(JsonSerializer.Serialize(ev, JsonOpts));
        }
        return sb.ToString();
    }

    public static string FormatAuditAsCsvStatic(IReadOnlyList<ChainedAuditEventDto> events)
    {
        var sb = new StringBuilder();
        sb.AppendLine("eventId,timestampUtc,appId,tenantId,category,eventType,actorOrPrincipal,action,resource,policyVersion,outcome,prevHash,recordHash");
        foreach (var ev in events)
        {
            sb.AppendLine(string.Join(',',
                CsvEscape(ev.EventId),
                CsvEscape(ev.TimestampUtc.ToString("O")),
                CsvEscape(ev.AppId),
                CsvEscape(ev.TenantId ?? ""),
                CsvEscape(ev.Category),
                CsvEscape(ev.EventType),
                CsvEscape(ev.ActorOrPrincipal),
                CsvEscape(ev.Action ?? ""),
                CsvEscape(ev.Resource ?? ""),
                ev.PolicyVersion?.ToString() ?? "",
                CsvEscape(ev.Outcome),
                CsvEscape(ev.PrevHash),
                CsvEscape(ev.RecordHash)));
        }
        return sb.ToString();
    }

    // =========================================================================
    // 4. SCIM 2.0 Provisioning (Users & Groups -> Sentinel PIP Entities + Roles)
    // =========================================================================
    public async Task<ScimListResponseDto<ScimUserResourceDto>> ListScimUsersAsync(
        string appId,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var profiles = new Dictionary<string, ScimUserResourceDto>(StringComparer.Ordinal);
        var envelopes = await store.ListSecretsAsync($"scim/users/{appId}/", ct);
        foreach (var env in envelopes)
        {
            if (env.Metadata.TryGetValue("payload", out var json))
            {
                var dto = JsonSerializer.Deserialize<ScimUserResourceDto>(json, JsonOpts);
                if (dto is not null)
                    profiles[dto.Id] = dto;
            }
        }

        var entities = await store.ListEntitiesAsync(appId, entityType: "User", ct: ct, tenantId: tenantId);
        foreach (var ent in entities)
        {
            if (!profiles.ContainsKey(ent.EntityId))
                profiles[ent.EntityId] = MapEntityToScimUser(ent);
        }

        var resources = profiles.Values.OrderBy(u => u.Id, StringComparer.Ordinal).ToList();
        return new ScimListResponseDto<ScimUserResourceDto>(
            [ScimListSchema],
            resources.Count,
            1,
            resources.Count,
            resources);
    }

    public async Task<ScimUserResourceDto> ProvisionScimUserAsync(
        string appId,
        ScimCreateUserRequest req,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var userId = string.IsNullOrWhiteSpace(req.Id) ? req.UserName.Trim() : req.Id.Trim();
        var effectiveTenant = string.IsNullOrWhiteSpace(req.TenantId) ? AuthzScopes.AppLevelTenantId : req.TenantId.Trim();

        // Keep PIP User entity attributes empty by default so strict Cedar schemas
        // (e.g. `entity User in [Role];`) never reject undeclared SCIM profile fields.
        await store.UpsertEntitiesAsync(
            appId,
            [new EntityInputDto("User", userId, null, new Dictionary<string, object?>())],
            ct,
            effectiveTenant);

        var dto = new ScimUserResourceDto(
            [ScimUserSchema],
            userId,
            req.UserName.Trim(),
            req.DisplayName ?? req.UserName.Trim(),
            req.Active,
            req.Emails,
            req.Department);

        var key = $"scim/users/{appId}/{userId}";
        var json = JsonSerializer.Serialize(dto, JsonOpts);
        await store.WriteSecretAsync(key, new SecretEnvelope(
            KeyPath: key,
            SecretHash: Sha256Hex(json),
            Metadata: new Dictionary<string, string> { ["payload"] = json },
            CreatedAtUtc: DateTimeOffset.UtcNow,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddYears(10)), ct);

        await notifier.PublishEntityInvalidatedAsync(appId, "User", userId, ct, effectiveTenant);
        return dto;
    }

    public async Task<bool> DeprovisionScimUserAsync(
        string appId,
        string userId,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var effectiveTenant = string.IsNullOrWhiteSpace(tenantId) ? AuthzScopes.AppLevelTenantId : tenantId.Trim();

        // Revoke all active role grants for this user
        var grants = await store.ListAppRoleGrantsAsync(appId, ct, tenantId);
        foreach (var g in grants.Where(g => g.PrincipalType == "User" && g.PrincipalId == userId))
        {
            await store.RevokeRoleGrantAsync(appId, g.GrantId, ct);
        }

        // Mark SCIM profile inactive
        var key = $"scim/users/{appId}/{userId}";
        var existing = await store.ReadSecretAsync(key, ct);
        if (existing is not null && existing.Metadata.TryGetValue("payload", out var json))
        {
            var dto = JsonSerializer.Deserialize<ScimUserResourceDto>(json, JsonOpts);
            if (dto is not null)
            {
                var updatedJson = JsonSerializer.Serialize(dto with { Active = false }, JsonOpts);
                await store.WriteSecretAsync(key, existing with
                {
                    SecretHash = Sha256Hex(updatedJson),
                    Metadata = new Dictionary<string, string> { ["payload"] = updatedJson },
                }, ct);
            }
        }

        await notifier.PublishEntityInvalidatedAsync(appId, "User", userId, ct, effectiveTenant);
        return true;
    }

    public async Task<ScimListResponseDto<ScimGroupResourceDto>> ListScimGroupsAsync(
        string appId,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var roleEntities = await store.ListEntitiesAsync(appId, entityType: "Role", ct: ct, tenantId: tenantId);
        var grants = await store.ListAppRoleGrantsAsync(appId, ct, tenantId);

        var roleNames = roleEntities.Select(e => e.EntityId)
            .Concat(grants.Select(g => g.RoleId))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(r => r, StringComparer.Ordinal)
            .ToList();

        var groups = roleNames.Select(role =>
        {
            var members = grants
                .Where(g => g.RoleId == role && string.Equals(g.Status, "Active", StringComparison.OrdinalIgnoreCase) && (g.ExpiresAtUtc is null || g.ExpiresAtUtc > DateTimeOffset.UtcNow))
                .Select(g => new ScimGroupMemberDto(g.PrincipalId, g.PrincipalId))
                .DistinctBy(m => m.Value)
                .ToList();
            return new ScimGroupResourceDto([ScimGroupSchema], role, role, members);
        }).ToList();

        return new ScimListResponseDto<ScimGroupResourceDto>(
            [ScimListSchema],
            groups.Count,
            1,
            groups.Count,
            groups);
    }

    public async Task<ScimGroupResourceDto> ProvisionScimGroupAsync(
        string appId,
        ScimCreateGroupRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var roleName = req.DisplayName.Trim();
        var effectiveTenant = string.IsNullOrWhiteSpace(req.TenantId) ? AuthzScopes.AppLevelTenantId : req.TenantId.Trim();

        await store.UpsertEntitiesAsync(
            appId,
            [new EntityInputDto("Role", roleName, null, new Dictionary<string, object?> { ["displayName"] = roleName })],
            ct,
            effectiveTenant);

        var members = req.Members ?? [];
        foreach (var member in members)
        {
            await GrantScimRoleAsync(appId, member.Value, roleName, effectiveTenant, actor, ct);
        }

        return new ScimGroupResourceDto([ScimGroupSchema], roleName, roleName, members);
    }

    public async Task<ScimGroupResourceDto> PatchScimGroupAsync(
        string appId,
        string groupName,
        ScimPatchGroupRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.ScimProvisioning);
        var effectiveTenant = string.IsNullOrWhiteSpace(req.TenantId) ? AuthzScopes.AppLevelTenantId : req.TenantId.Trim();

        foreach (var op in req.Operations)
        {
            var verb = op.Op.Trim().ToLowerInvariant();
            var members = op.Value ?? [];
            if (verb == "add")
            {
                foreach (var m in members)
                    await GrantScimRoleAsync(appId, m.Value, groupName, effectiveTenant, actor, ct);
            }
            else if (verb == "remove")
            {
                var grants = await store.ListAppRoleGrantsAsync(appId, ct, req.TenantId);
                var removeSet = members.Select(m => m.Value).ToHashSet(StringComparer.Ordinal);
                foreach (var g in grants.Where(g => g.RoleId == groupName && removeSet.Contains(g.PrincipalId)))
                {
                    await store.RevokeRoleGrantAsync(appId, g.GrantId, ct);
                    await notifier.PublishEntityInvalidatedAsync(appId, "User", g.PrincipalId, ct, effectiveTenant);
                }
            }
        }

        var updatedList = await ListScimGroupsAsync(appId, req.TenantId, ct);
        return updatedList.Resources.FirstOrDefault(g => g.Id == groupName)
            ?? new ScimGroupResourceDto([ScimGroupSchema], groupName, groupName, []);
    }

    private async Task GrantScimRoleAsync(
        string appId,
        string userId,
        string roleName,
        string tenantId,
        string actor,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var grant = new PrincipalRoleGrant(
            GrantId: $"scim_{Guid.NewGuid():N}"[..20],
            AppId: appId,
            PrincipalType: "User",
            PrincipalId: userId.Trim(),
            RoleId: roleName,
            GrantType: "Permanent",
            Status: "Active",
            ValidFromUtc: now,
            ExpiresAtUtc: null,
            Reason: "SCIM 2.0 Group Provisioning",
            GrantedBy: actor,
            UpdatedAtUtc: now,
            TenantId: tenantId);
        await store.CreateRoleGrantAsync(grant, ct);
        await notifier.PublishEntityInvalidatedAsync(appId, "User", userId.Trim(), ct, tenantId);
    }

    private static ScimUserResourceDto MapEntityToScimUser(StoredEntity e)
    {
        var attrs = e.Attributes;
        string? GetStr(string key) => attrs.TryGetValue(key, out var v) ? v?.ToString() : null;
        var active = !attrs.TryGetValue("active", out var act) || act is not false;
        var email = GetStr("email");

        return new ScimUserResourceDto(
            [ScimUserSchema],
            e.EntityId,
            GetStr("userName") ?? e.EntityId,
            GetStr("displayName") ?? e.EntityId,
            active,
            email is not null ? [new ScimEmailDto(email)] : null,
            GetStr("department"));
    }

    private static string ApprovalPrefix(string appId) => $"governance/approvals/{appId}/";

    private async Task SaveApprovalDtoAsync(PolicyApprovalRequestDto dto, CancellationToken ct)
    {
        var key = $"{ApprovalPrefix(dto.AppId)}{dto.ApprovalId}";
        var json = JsonSerializer.Serialize(dto, JsonOpts);
        await store.WriteSecretAsync(key, new SecretEnvelope(
            KeyPath: key,
            SecretHash: Sha256Hex(json),
            Metadata: new Dictionary<string, string>
            {
                ["appId"] = dto.AppId,
                ["status"] = dto.Status,
                ["payload"] = json,
            },
            CreatedAtUtc: dto.RequestedAtUtc,
            ExpiresAtUtc: dto.RequestedAtUtc.AddYears(5)), ct);
    }

    private async Task<PolicyApprovalRequestDto?> GetApprovalDtoAsync(string appId, string approvalId, CancellationToken ct)
    {
        var env = await store.ReadSecretAsync($"{ApprovalPrefix(appId)}{approvalId}", ct);
        if (env is null || !env.Metadata.TryGetValue("payload", out var json))
            return null;
        return JsonSerializer.Deserialize<PolicyApprovalRequestDto>(json, JsonOpts);
    }

    private static bool TrySplitEntityRef(string raw, out string type, out string id)
    {
        // Handles "User::\"alice\"", "BrandDamApp::User::\"alice\"", or "User:alice"
        var trimmed = raw.Trim();
        var idx = trimmed.LastIndexOf("::", StringComparison.Ordinal);
        if (idx > 0)
        {
            var rawType = trimmed[..idx];
            var lastTypeSep = rawType.LastIndexOf("::", StringComparison.Ordinal);
            type = lastTypeSep >= 0 ? rawType[(lastTypeSep + 2)..] : rawType;
            id = trimmed[(idx + 2)..].Trim('"');
            return !string.IsNullOrEmpty(type) && !string.IsNullOrEmpty(id);
        }
        var colon = trimmed.IndexOf(':');
        if (colon > 0)
        {
            type = trimmed[..colon];
            id = trimmed[(colon + 1)..].Trim('"');
            return !string.IsNullOrEmpty(type) && !string.IsNullOrEmpty(id);
        }
        type = "";
        id = "";
        return false;
    }

    private static string StripActionPrefix(string rawAction)
    {
        var idx = rawAction.LastIndexOf("::", StringComparison.Ordinal);
        return idx >= 0 ? rawAction[(idx + 2)..].Trim('"') : rawAction.Trim('"');
    }

    private static string Sha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static string CsvEscape(string s)
    {
        if (s.Contains(',') || s.Contains('"') || s.Contains('\n') || s.Contains('\r'))
            return $"\"{s.Replace("\"", "\"\"")}\"";
        return s;
    }
}
