using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Enterprise.Compliance;

namespace Platform.Authz.Enterprise.Workflows;

/// <summary>
/// Section 2 Enterprise Workflows & GitOps Service (BSL 1.1 -> GPLv2 after 4 years):
/// - GitOps Policy Sync & Cryptographically Signed Bundles
/// - Self-Service JIT Break-Glass Elevation Workflows
/// - Environment Promotion Pipelines (Dev -> Staging -> Prod)
/// </summary>
public sealed class EnterpriseWorkflowService(
    IAuthzStore store,
    PolicyLifecycleService lifecycle,
    PrincipalManagementService principals,
    IPolicyGovernanceService governance,
    EnterpriseComplianceService compliance,
    ISentinelEditionInfo editionInfo,
    IConfiguration configuration,
    TimeProvider clock)
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private string BundleSigningSecret =>
        configuration["Enterprise:BundleSigningKey"]
        ?? configuration["Auth:PlatformAdminKey"]
        ?? "sentinel-ee-bundle-signing-key-v2";

    private void EnsureFeature(string feature)
    {
        if (!editionInfo.IsFeatureEnabled(feature))
            throw new EnterpriseFeatureUnavailableException(feature);
    }

    // =========================================================================
    // 5. GitOps Policy Sync & Cryptographically Signed Bundles
    // =========================================================================
    public async Task<GitOpsConfigDto> UpsertGitOpsConfigAsync(
        string appId,
        UpsertGitOpsConfigRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.GitOpsSignedBundles);
        if (string.IsNullOrWhiteSpace(req.RepositoryUrl) || string.IsNullOrWhiteSpace(req.Branch))
            throw new AuthzValidationException("repositoryUrl and branch are required.");

        var dto = new GitOpsConfigDto(
            AppId: appId,
            RepositoryUrl: req.RepositoryUrl.Trim(),
            Branch: req.Branch.Trim(),
            PolicyPath: string.IsNullOrWhiteSpace(req.PolicyPath) ? "policies/" : req.PolicyPath.Trim(),
            RequireSignedBundles: req.RequireSignedBundles,
            HasWebhookSecret: !string.IsNullOrWhiteSpace(req.WebhookSecret),
            UpdatedBy: actor,
            UpdatedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/gitops/config/{appId}", dto, ct);
        return dto;
    }

    public async Task<GitOpsConfigDto?> GetGitOpsConfigAsync(string appId, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.GitOpsSignedBundles);
        return await ReadJsonAsync<GitOpsConfigDto>($"ee/gitops/config/{appId}", ct);
    }

    public async Task<SignedBundleAttestationDto> SignPolicyBundleAsync(
        string appId,
        string policyId,
        long version,
        SignBundleRequest req,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.gitops.sign");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", policyId);
        activity?.SetTag("sentinel.policy_version", version);
        activity?.SetTag("sentinel.actor", actor);
        EnsureFeature(SentinelFeatures.GitOpsSignedBundles);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        var bundle = await store.GetPolicyVersionAsync(appId, version, ct, effectivePolicyId)
            ?? throw new KeyNotFoundException($"Policy '{effectivePolicyId}' version v{version} not found.");

        var keyId = string.IsNullOrWhiteSpace(req.SignerKeyId) ? "sentinel-ee-k1" : req.SignerKeyId.Trim();
        var canonical = BuildCanonicalBundlePayload(appId, effectivePolicyId, version, bundle.ChecksumSha256, req.GitCommitSha, keyId);
        var sigB64 = ComputeHmacBase64(canonical, BundleSigningSecret);

        var attestation = new SignedBundleAttestationDto(
            AppId: appId,
            PolicyId: effectivePolicyId,
            Version: version,
            ChecksumSha256: bundle.ChecksumSha256,
            SignatureAlgorithm: "HMAC-SHA256",
            SignatureBase64: sigB64,
            SignerKeyId: keyId,
            GitCommitSha: req.GitCommitSha?.Trim(),
            GitBranch: req.GitBranch?.Trim(),
            SignedBy: actor,
            SignedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/gitops/sigs/{appId}/{effectivePolicyId}/v{version}", attestation, ct);
        return attestation;
    }

    public async Task<BundleSignatureVerificationDto> VerifyPolicyBundleSignatureAsync(
        string appId,
        string policyId,
        long version,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.GitOpsSignedBundles);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        var bundle = await store.GetPolicyVersionAsync(appId, version, ct, effectivePolicyId)
            ?? throw new KeyNotFoundException($"Policy '{effectivePolicyId}' version v{version} not found.");

        var att = await ReadJsonAsync<SignedBundleAttestationDto>($"ee/gitops/sigs/{appId}/{effectivePolicyId}/v{version}", ct);
        if (att is null)
        {
            return new BundleSignatureVerificationDto(
                appId, effectivePolicyId, version,
                IsSigned: false, SignatureValid: false, ChecksumMatchesCurrentBundle: false,
                Message: $"Policy '{effectivePolicyId}' v{version} has no cryptographic signature attestation.",
                Attestation: null);
        }

        var canonical = BuildCanonicalBundlePayload(appId, effectivePolicyId, version, att.ChecksumSha256, att.GitCommitSha, att.SignerKeyId);
        var expectedSig = ComputeHmacBase64(canonical, BundleSigningSecret);
        var sigValid = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(att.SignatureBase64),
            Encoding.UTF8.GetBytes(expectedSig));
        var checksumMatches = string.Equals(att.ChecksumSha256, bundle.ChecksumSha256, StringComparison.OrdinalIgnoreCase);

        return new BundleSignatureVerificationDto(
            appId, effectivePolicyId, version,
            IsSigned: true,
            SignatureValid: sigValid,
            ChecksumMatchesCurrentBundle: checksumMatches,
            Message: sigValid && checksumMatches
                ? "Signature valid and checksum matches current immutable policy bundle."
                : "Signature verification or bundle checksum check failed.",
            Attestation: att);
    }

    // =========================================================================
    // 6. Self-Service JIT Break-Glass Elevation Workflows
    // =========================================================================
    public async Task<BreakGlassRequestDto> SubmitBreakGlassRequestAsync(
        string appId,
        CreateBreakGlassRequest req,
        string requestedBy,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.break_glass.request");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.principal_id", req.PrincipalId);
        activity?.SetTag("sentinel.role_id", req.RoleId);
        activity?.SetTag("sentinel.ee.ticket_id", req.TicketId);
        activity?.SetTag("sentinel.ee.duration_minutes", req.DurationMinutes);
        activity?.SetTag("sentinel.actor", requestedBy);
        EnsureFeature(SentinelFeatures.JitBreakGlass);
        SentinelTelemetry.EnterpriseBreakGlassCounter.Add(1,
            new KeyValuePair<string, object?>("sentinel.app_id", appId),
            new KeyValuePair<string, object?>("sentinel.ee.action", "request"));
        if (string.IsNullOrWhiteSpace(req.PrincipalId) || string.IsNullOrWhiteSpace(req.RoleId))
            throw new AuthzValidationException("principalId and roleId are required.");
        if (string.IsNullOrWhiteSpace(req.TicketId) || string.IsNullOrWhiteSpace(req.Justification))
            throw new AuthzValidationException("ticketId and justification are required for break-glass elevation.");
        if (req.DurationMinutes < 1 || req.DurationMinutes > 1440)
            throw new AuthzValidationException("durationMinutes must be between 1 and 1440 (24 hours).");

        var dto = new BreakGlassRequestDto(
            RequestId: $"bg_{Guid.NewGuid():N}"[..16],
            AppId: appId,
            PrincipalType: string.IsNullOrWhiteSpace(req.PrincipalType) ? "User" : req.PrincipalType.Trim(),
            PrincipalId: req.PrincipalId.Trim(),
            RoleId: req.RoleId.Trim(),
            TenantId: string.IsNullOrWhiteSpace(req.TenantId) ? null : req.TenantId.Trim(),
            DurationMinutes: req.DurationMinutes,
            TicketId: req.TicketId.Trim(),
            Justification: req.Justification.Trim(),
            Status: "Pending",
            RequestedBy: requestedBy,
            RequestedAtUtc: clock.GetUtcNow(),
            ReviewedBy: null,
            ReviewedAtUtc: null,
            ReviewComment: null,
            IssuedGrantId: null,
            ExpiresAtUtc: null);

        await SaveJsonAsync($"ee/breakglass/{appId}/{dto.RequestId}", dto, ct);
        return dto;
    }

    public async Task<IReadOnlyList<BreakGlassRequestDto>> ListBreakGlassRequestsAsync(
        string appId,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.JitBreakGlass);
        var list = await ListJsonAsync<BreakGlassRequestDto>($"ee/breakglass/{appId}/", ct);
        return list.OrderByDescending(r => r.RequestedAtUtc).ToList();
    }

    public async Task<BreakGlassRequestDto> ApproveBreakGlassRequestAsync(
        string appId,
        string requestId,
        string reviewer,
        ReviewBreakGlassRequest req,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.break_glass.approve");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.ee.request_id", requestId);
        activity?.SetTag("sentinel.actor", reviewer);
        EnsureFeature(SentinelFeatures.JitBreakGlass);
        SentinelTelemetry.EnterpriseBreakGlassCounter.Add(1,
            new KeyValuePair<string, object?>("sentinel.app_id", appId),
            new KeyValuePair<string, object?>("sentinel.ee.action", "approve"));
        var key = $"ee/breakglass/{appId}/{requestId}";
        var existing = await ReadJsonAsync<BreakGlassRequestDto>(key, ct)
            ?? throw new KeyNotFoundException($"Break-glass request '{requestId}' not found.");

        if (existing.Status != "Pending")
            throw new InvalidOperationException($"Break-glass request '{requestId}' is already '{existing.Status}'.");

        if (string.Equals(existing.RequestedBy, reviewer, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("4-Eyes separation of duties: requester cannot approve their own break-glass elevation.");

        var expiresAt = clock.GetUtcNow().AddMinutes(existing.DurationMinutes);
        var grant = await principals.GrantTemporaryRoleAsync(
            appId,
            existing.PrincipalType,
            existing.PrincipalId,
            new GrantTemporaryRoleRequest(
                RoleId: existing.RoleId,
                DurationMinutes: existing.DurationMinutes,
                Reason: $"Break-Glass [{existing.TicketId}]: {existing.Justification}",
                TenantId: existing.TenantId),
            reviewer,
            ct);

        var updated = existing with
        {
            Status = "Approved",
            ReviewedBy = reviewer,
            ReviewedAtUtc = clock.GetUtcNow(),
            ReviewComment = req.Comment?.Trim() ?? "Approved",
            IssuedGrantId = grant.GrantId,
            ExpiresAtUtc = grant.ExpiresAtUtc ?? expiresAt
        };
        await SaveJsonAsync(key, updated, ct);

        await compliance.EmitEventBestEffortAsync(appId, "BreakGlassApproved", new
        {
            appId,
            requestId,
            principalId = existing.PrincipalId,
            roleId = existing.RoleId,
            ticketId = existing.TicketId,
            reviewer,
            expiresAtUtc = updated.ExpiresAtUtc
        }, ct);

        return updated;
    }

    public async Task<BreakGlassRequestDto> RejectBreakGlassRequestAsync(
        string appId,
        string requestId,
        string reviewer,
        ReviewBreakGlassRequest req,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.JitBreakGlass);
        var key = $"ee/breakglass/{appId}/{requestId}";
        var existing = await ReadJsonAsync<BreakGlassRequestDto>(key, ct)
            ?? throw new KeyNotFoundException($"Break-glass request '{requestId}' not found.");

        if (existing.Status != "Pending")
            throw new InvalidOperationException($"Break-glass request '{requestId}' is already '{existing.Status}'.");

        var updated = existing with
        {
            Status = "Rejected",
            ReviewedBy = reviewer,
            ReviewedAtUtc = clock.GetUtcNow(),
            ReviewComment = req.Comment?.Trim() ?? "Rejected"
        };
        await SaveJsonAsync(key, updated, ct);
        return updated;
    }

    // =========================================================================
    // 7. Environment Promotion Pipelines (Dev -> Staging -> Prod)
    // =========================================================================
    public async Task<PromotionPipelineDto> UpsertPromotionPipelineAsync(
        string appId,
        UpsertPromotionPipelineRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.EnvPromotionPipelines);
        if (req.Stages is null || req.Stages.Count == 0)
            throw new AuthzValidationException("At least one environment stage is required.");

        var dto = new PromotionPipelineDto(
            AppId: appId,
            Stages: req.Stages,
            UpdatedBy: actor,
            UpdatedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/promotions/pipeline/{appId}", dto, ct);
        return dto;
    }

    public async Task<PromotionPipelineDto> GetPromotionPipelineAsync(string appId, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.EnvPromotionPipelines);
        var stored = await ReadJsonAsync<PromotionPipelineDto>($"ee/promotions/pipeline/{appId}", ct);
        if (stored is not null) return stored;

        // Sensible default Dev -> Staging -> Prod pipeline
        return new PromotionPipelineDto(
            AppId: appId,
            Stages:
            [
                new EnvironmentStageGateDto("dev", AuthzScopes.DefaultPolicyId, RequireTestSuitePass: false, RequireSignedBundle: false, RequireZeroReplayRegressions: false, RequireSecondApprover: false),
                new EnvironmentStageGateDto("staging", AuthzScopes.DefaultPolicyId, RequireTestSuitePass: true, RequireSignedBundle: false, RequireZeroReplayRegressions: false, RequireSecondApprover: false),
                new EnvironmentStageGateDto("prod", AuthzScopes.DefaultPolicyId, RequireTestSuitePass: true, RequireSignedBundle: true, RequireZeroReplayRegressions: true, RequireSecondApprover: true)
            ],
            UpdatedBy: "system-default",
            UpdatedAtUtc: clock.GetUtcNow());
    }

    public async Task<PromotionRecordDto> ExecutePromotionAsync(
        string appId,
        ExecutePromotionRequest req,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.gitops.promote");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_version", req.Version);
        activity?.SetTag("sentinel.ee.target_env", req.ToEnvironment);
        activity?.SetTag("sentinel.actor", actor);
        EnsureFeature(SentinelFeatures.EnvPromotionPipelines);
        var pipeline = await GetPromotionPipelineAsync(appId, ct);
        var targetStage = pipeline.Stages.FirstOrDefault(s =>
            string.Equals(s.EnvironmentName, req.ToEnvironment, StringComparison.OrdinalIgnoreCase))
            ?? throw new KeyNotFoundException($"Target environment '{req.ToEnvironment}' is not configured in pipeline.");

        var policyId = string.IsNullOrWhiteSpace(targetStage.PolicyId) ? AuthzScopes.DefaultPolicyId : targetStage.PolicyId;
        var checks = new List<PromotionGateCheckDto>();

        // Gate 1: Policy Test Suite
        if (targetStage.RequireTestSuitePass)
        {
            var run = await compliance.RunPolicyTestSuiteAsync(appId, policyId, req.Version, null, ct);
            checks.Add(new PromotionGateCheckDto(
                "PolicyTestSuite",
                run.AllPassed,
                run.AllPassed
                    ? $"All {run.PassedCount} assertion(s) passed."
                    : $"{run.FailedCount} of {run.PassedCount + run.FailedCount} assertion(s) failed."));
        }

        // Gate 2: Signed Bundle Attestation
        if (targetStage.RequireSignedBundle)
        {
            var sig = await VerifyPolicyBundleSignatureAsync(appId, policyId, req.Version, ct);
            var ok = sig.IsSigned && sig.SignatureValid && sig.ChecksumMatchesCurrentBundle;
            checks.Add(new PromotionGateCheckDto("SignedBundleAttestation", ok, sig.Message));
        }

        // Gate 3: Zero What-If Replay Regressions (Allow -> Deny)
        if (targetStage.RequireZeroReplayRegressions)
        {
            var replay = await governance.ReplayHistoricalAuditAsync(appId, policyId, req.Version, new PolicyReplayRequest(100), ct);
            var ok = replay.AllowToDenyCount == 0;
            checks.Add(new PromotionGateCheckDto(
                "ZeroReplayRegressions",
                ok,
                ok ? $"0 Allow→Deny regressions across {replay.TotalEvaluated} historical event(s)."
                   : $"{replay.AllowToDenyCount} Allow→Deny regression(s) detected."));
        }

        // Gate 4: Second Approver (4-Eyes)
        if (targetStage.RequireSecondApprover)
        {
            var ok = !string.IsNullOrWhiteSpace(req.SecondApprover) &&
                     !string.Equals(req.SecondApprover.Trim(), actor, StringComparison.OrdinalIgnoreCase);
            checks.Add(new PromotionGateCheckDto(
                "SecondApprover",
                ok,
                ok ? $"Co-approved by '{req.SecondApprover}'."
                   : "A distinct second approver is required for this environment."));
        }

        var succeeded = checks.All(c => c.Passed);
        if (succeeded)
        {
            await lifecycle.ActivateExistingVersionAsync(
                appId,
                req.Version,
                new ActivateVersionRequest(req.Reason ?? $"Promoted {req.FromEnvironment} -> {req.ToEnvironment} (v{req.Version})"),
                actor,
                ct,
                policyId);

            await compliance.EmitEventBestEffortAsync(appId, "PolicyActivated", new
            {
                appId,
                policyId,
                version = req.Version,
                fromEnvironment = req.FromEnvironment,
                toEnvironment = req.ToEnvironment,
                promotedBy = actor
            }, ct);
        }

        var record = new PromotionRecordDto(
            PromotionId: $"prm_{Guid.NewGuid():N}"[..16],
            AppId: appId,
            FromEnvironment: req.FromEnvironment,
            ToEnvironment: req.ToEnvironment,
            PolicyId: policyId,
            Version: req.Version,
            Succeeded: succeeded,
            GateChecks: checks,
            PromotedBy: actor,
            SecondApprover: req.SecondApprover,
            Reason: req.Reason,
            ExecutedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/promotions/history/{appId}/{record.PromotionId}", record, ct);
        return record;
    }

    public async Task<IReadOnlyList<PromotionRecordDto>> ListPromotionsAsync(string appId, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.EnvPromotionPipelines);
        var list = await ListJsonAsync<PromotionRecordDto>($"ee/promotions/history/{appId}/", ct);
        return list.OrderByDescending(p => p.ExecutedAtUtc).ToList();
    }

    // =========================================================================
    // Helpers
    // =========================================================================
    private static string BuildCanonicalBundlePayload(
        string appId, string policyId, long version, string checksumSha256, string? gitCommitSha, string keyId) =>
        $"{appId}|{policyId}|v{version}|{checksumSha256}|{gitCommitSha ?? ""}|{keyId}";

    private static string ComputeHmacBase64(string payload, string secret)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
    }

    private Task SaveJsonAsync<T>(string key, T value, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(value, JsonOpts);
        var now = clock.GetUtcNow();
        return store.WriteSecretAsync(key, new SecretEnvelope(
            KeyPath: key,
            SecretHash: Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant(),
            Metadata: new Dictionary<string, string> { ["payload"] = json },
            CreatedAtUtc: now,
            ExpiresAtUtc: now.AddYears(10)), ct);
    }

    private async Task<T?> ReadJsonAsync<T>(string key, CancellationToken ct) where T : class
    {
        var env = await store.ReadSecretAsync(key, ct);
        if (env is null || !env.Metadata.TryGetValue("payload", out var raw)) return null;
        return JsonSerializer.Deserialize<T>(raw, JsonOpts);
    }

    private async Task<List<T>> ListJsonAsync<T>(string prefix, CancellationToken ct) where T : class
    {
        var envs = await store.ListSecretsAsync(prefix, ct);
        var list = new List<T>(envs.Count);
        foreach (var e in envs)
        {
            if (e.Metadata.TryGetValue("payload", out var raw))
            {
                var item = JsonSerializer.Deserialize<T>(raw, JsonOpts);
                if (item is not null) list.Add(item);
            }
        }
        return list;
    }
}
