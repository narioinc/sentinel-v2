using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Enterprise.Compliance;

/// <summary>
/// Section 1 Enterprise Compliance & Risk Service (BSL 1.1 -> GPLv2 after 4 years):
/// - Access Reviews & Recertification Campaigns
/// - Policy Guardrails & Pre-Activation Test Suites + Static Analysis
/// - Real-Time SIEM & Webhook Streaming (HMAC-SHA256 signed)
/// - Blast-Radius & Least-Privilege Analytics
/// </summary>
public sealed class EnterpriseComplianceService(
    IAuthzStore store,
    IAuthorizationEngine engine,
    AppKeyManagementService keyService,
    ISentinelEditionInfo editionInfo,
    TimeProvider clock)
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private static readonly HttpClient WebhookHttp = new() { Timeout = TimeSpan.FromSeconds(5) };

    private void EnsureFeature(string feature)
    {
        if (!editionInfo.IsFeatureEnabled(feature))
            throw new EnterpriseFeatureUnavailableException(feature);
    }

    // =========================================================================
    // 1. Access Reviews & Recertification Campaigns
    // =========================================================================
    public async Task<AccessReviewCampaignDto> CreateAccessReviewCampaignAsync(
        string appId,
        CreateAccessReviewCampaignRequest req,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.access_review.create");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.actor", actor);
        EnsureFeature(SentinelFeatures.AccessReviews);
        if (string.IsNullOrWhiteSpace(req.Name))
            throw new AuthzValidationException("Campaign name is required.");

        var now = clock.GetUtcNow();
        var items = new List<AccessReviewItemDto>();

        var grants = await store.ListAppRoleGrantsAsync(appId, ct);
        foreach (var g in grants.Where(x => x.Status == "Active" && (x.ExpiresAtUtc is null || x.ExpiresAtUtc > now)))
        {
            items.Add(new AccessReviewItemDto(
                ItemId: $"rev_{Guid.NewGuid():N}"[..16],
                TargetType: "RoleGrant",
                TargetId: g.GrantId,
                SubjectDisplay: $"{g.PrincipalType}::{g.PrincipalId}",
                AccessSummary: $"Role '{g.RoleId}' ({(g.ExpiresAtUtc is null ? "Permanent" : $"Expires {g.ExpiresAtUtc:u}")})",
                Status: "Pending",
                ReviewedBy: null,
                ReviewedAtUtc: null,
                Comment: null));
        }

        if (req.IncludeApiKeys)
        {
            var keys = await keyService.ListKeysAsync(appId, ct);
            foreach (var k in keys.Where(x => x.Status == "Active"))
            {
                items.Add(new AccessReviewItemDto(
                    ItemId: $"rev_{Guid.NewGuid():N}"[..16],
                    TargetType: "ApiKey",
                    TargetId: k.KeyId,
                    SubjectDisplay: $"ApiKey::{k.Name}",
                    AccessSummary: $"Key {k.KeyPrefix}... ({k.Policy.Statements.Count} policy statements)",
                    Status: "Pending",
                    ReviewedBy: null,
                    ReviewedAtUtc: null,
                    Comment: null));
            }
        }

        var campaign = new AccessReviewCampaignDto(
            CampaignId: $"cmp_{Guid.NewGuid():N}"[..16],
            AppId: appId,
            Name: req.Name.Trim(),
            Description: req.Description?.Trim(),
            Status: items.Count == 0 ? "Completed" : "Open",
            CreatedBy: actor,
            CreatedAtUtc: now,
            DueAtUtc: now.AddDays(Math.Clamp(req.DueInDays, 1, 365)),
            Items: items);

        await SaveJsonAsync($"ee/reviews/{appId}/{campaign.CampaignId}", campaign, ct);
        return campaign;
    }

    public async Task<IReadOnlyList<AccessReviewCampaignDto>> ListAccessReviewCampaignsAsync(
        string appId,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.AccessReviews);
        var list = await ListJsonAsync<AccessReviewCampaignDto>($"ee/reviews/{appId}/", ct);
        return list.OrderByDescending(c => c.CreatedAtUtc).ToList();
    }

    public async Task<AccessReviewCampaignDto> DecideAccessReviewItemAsync(
        string appId,
        string campaignId,
        string itemId,
        AccessReviewDecisionRequest req,
        string reviewer,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.access_review.decision");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.ee.campaign_id", campaignId);
        activity?.SetTag("sentinel.ee.item_id", itemId);
        activity?.SetTag("sentinel.ee.decision", req.Decision);
        activity?.SetTag("sentinel.actor", reviewer);
        EnsureFeature(SentinelFeatures.AccessReviews);
        var key = $"ee/reviews/{appId}/{campaignId}";
        var campaign = await ReadJsonAsync<AccessReviewCampaignDto>(key, ct)
            ?? throw new KeyNotFoundException($"Access review campaign '{campaignId}' not found.");

        var isCertify = string.Equals(req.Decision, "Certify", StringComparison.OrdinalIgnoreCase);
        var isRevoke = string.Equals(req.Decision, "Revoke", StringComparison.OrdinalIgnoreCase);
        if (!isCertify && !isRevoke)
            throw new AuthzValidationException("Decision must be 'Certify' or 'Revoke'.");

        var now = clock.GetUtcNow();
        var updatedItems = new List<AccessReviewItemDto>(campaign.Items.Count);
        var found = false;

        foreach (var item in campaign.Items)
        {
            if (item.ItemId != itemId)
            {
                updatedItems.Add(item);
                continue;
            }
            found = true;

            if (isRevoke)
            {
                if (item.TargetType == "RoleGrant")
                    await store.RevokeRoleGrantAsync(appId, item.TargetId, ct);
                else if (item.TargetType == "ApiKey")
                    await keyService.RevokeKeyAsync(appId, item.TargetId, ct);
            }

            updatedItems.Add(item with
            {
                Status = isRevoke ? "Revoked" : "Certified",
                ReviewedBy = reviewer,
                ReviewedAtUtc = now,
                Comment = req.Comment?.Trim()
            });
        }

        if (!found)
            throw new KeyNotFoundException($"Review item '{itemId}' not found in campaign '{campaignId}'.");

        var allDecided = updatedItems.All(i => i.Status != "Pending");
        var updated = campaign with
        {
            Status = allDecided ? "Completed" : "Open",
            Items = updatedItems
        };
        await SaveJsonAsync(key, updated, ct);
        return updated;
    }

    public async Task<string> ExportAccessReviewEvidenceCsvAsync(
        string appId,
        string campaignId,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.AccessReviews);
        var campaign = await ReadJsonAsync<AccessReviewCampaignDto>($"ee/reviews/{appId}/{campaignId}", ct)
            ?? throw new KeyNotFoundException($"Access review campaign '{campaignId}' not found.");

        var sb = new StringBuilder();
        sb.AppendLine("campaignId,campaignName,itemId,targetType,targetId,subject,accessSummary,status,reviewedBy,reviewedAtUtc,comment");
        foreach (var i in campaign.Items)
        {
            sb.AppendLine(string.Join(",",
                Csv(campaign.CampaignId),
                Csv(campaign.Name),
                Csv(i.ItemId),
                Csv(i.TargetType),
                Csv(i.TargetId),
                Csv(i.SubjectDisplay),
                Csv(i.AccessSummary),
                Csv(i.Status),
                Csv(i.ReviewedBy ?? ""),
                Csv(i.ReviewedAtUtc?.ToString("O") ?? ""),
                Csv(i.Comment ?? "")));
        }
        return sb.ToString();
    }

    // =========================================================================
    // 2. Policy Guardrails & Pre-Activation Test Suites + Static Analysis
    // =========================================================================
    public async Task<PolicyTestSuiteDto> UpsertPolicyTestSuiteAsync(
        string appId,
        UpsertPolicyTestSuiteRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.PolicyTestSuites);
        var policyId = string.IsNullOrWhiteSpace(req.PolicyId) ? AuthzScopes.DefaultPolicyId : req.PolicyId.Trim();
        var cases = (req.Cases ?? []).Select((c, idx) =>
            string.IsNullOrWhiteSpace(c.CaseId) ? c with { CaseId = $"case_{idx + 1}" } : c).ToList();

        var suite = new PolicyTestSuiteDto(
            AppId: appId,
            PolicyId: policyId,
            BlockActivationOnFailure: req.BlockActivationOnFailure,
            Cases: cases,
            UpdatedBy: actor,
            UpdatedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/testsuites/{appId}/{policyId}", suite, ct);
        return suite;
    }

    public async Task<PolicyTestSuiteDto?> GetPolicyTestSuiteAsync(
        string appId,
        string policyId = AuthzScopes.DefaultPolicyId,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.PolicyTestSuites);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        return await ReadJsonAsync<PolicyTestSuiteDto>($"ee/testsuites/{appId}/{effectivePolicyId}", ct);
    }

    public async Task<PolicyTestRunResultDto> RunPolicyTestSuiteAsync(
        string appId,
        string policyId,
        long version,
        IReadOnlyList<PolicyAssertionCaseDto>? adHocCases = null,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.policy_tests.run");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.policy_id", policyId);
        activity?.SetTag("sentinel.policy_version", version);
        EnsureFeature(SentinelFeatures.PolicyTestSuites);
        var effectivePolicyId = string.IsNullOrWhiteSpace(policyId) ? AuthzScopes.DefaultPolicyId : policyId.Trim();
        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"App '{appId}' not found.");
        var bundle = await store.GetPolicyVersionAsync(appId, version, ct, effectivePolicyId)
            ?? throw new KeyNotFoundException($"Policy '{effectivePolicyId}' version v{version} not found.");

        var cases = adHocCases;
        if (cases is null)
        {
            var stored = await GetPolicyTestSuiteAsync(appId, effectivePolicyId, ct);
            cases = stored?.Cases ?? [];
        }

        var outcomes = new List<PolicyAssertionOutcomeDto>(cases.Count);
        foreach (var c in cases)
        {
            try
            {
                var res = await engine.EvaluatePlaygroundAsync(new PlaygroundEvaluateRequest(
                    Namespace: app.Namespace,
                    Policies: bundle.PoliciesSource,
                    Schema: bundle.SchemaSource,
                    Principal: new PrincipalCheckInputDto(c.PrincipalType, c.PrincipalId, c.Roles, c.PrincipalAttributes),
                    Action: c.Action,
                    Resource: new ResourceCheckInputDto(c.ResourceType, c.ResourceId, null, c.ResourceAttributes),
                    Context: c.Context), ct);

                var passed = res.Allowed == c.ExpectedAllowed;
                outcomes.Add(new PolicyAssertionOutcomeDto(
                    CaseId: c.CaseId,
                    Name: c.Name,
                    ExpectedAllowed: c.ExpectedAllowed,
                    ActualAllowed: res.Allowed,
                    Passed: passed,
                    DeterminingPolicies: res.DeterminingPolicies));
            }
            catch (Exception ex)
            {
                outcomes.Add(new PolicyAssertionOutcomeDto(
                    CaseId: c.CaseId,
                    Name: c.Name,
                    ExpectedAllowed: c.ExpectedAllowed,
                    ActualAllowed: false,
                    Passed: false,
                    DeterminingPolicies: [],
                    Error: ex.Message));
            }
        }

        var findings = AnalyzePoliciesStatic(bundle.PoliciesSource);
        var passedCount = outcomes.Count(o => o.Passed);
        var failedCount = outcomes.Count - passedCount;

        return new PolicyTestRunResultDto(
            AppId: appId,
            PolicyId: effectivePolicyId,
            Version: version,
            AllPassed: failedCount == 0,
            PassedCount: passedCount,
            FailedCount: failedCount,
            Outcomes: outcomes,
            StaticFindings: findings,
            ExecutedAtUtc: clock.GetUtcNow());
    }

    public static IReadOnlyList<StaticAnalysisFindingDto> AnalyzePoliciesStatic(string cedarPolicies)
    {
        var findings = new List<StaticAnalysisFindingDto>();
        if (string.IsNullOrWhiteSpace(cedarPolicies))
            return findings;

        var idMatches = Regex.Matches(cedarPolicies, @"@id\s*\(\s*""([^""]+)""\s*\)");
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match m in idMatches)
        {
            var id = m.Groups[1].Value;
            if (!seenIds.Add(id))
            {
                findings.Add(new StaticAnalysisFindingDto(
                    "Medium", "DUPLICATE_POLICY_ID", id,
                    $"Duplicate @id(\"{id}\") annotation detected; audit attribution may be ambiguous."));
            }
        }

        // Detect unconditional wildcard permit: permit (principal, action, resource);
        if (Regex.IsMatch(cedarPolicies, @"permit\s*\(\s*principal\s*,\s*action\s*,\s*resource\s*\)\s*;", RegexOptions.Singleline))
        {
            findings.Add(new StaticAnalysisFindingDto(
                "High", "WILDCARD_PERMIT_ALL", "(wildcard)",
                "Unconditional wildcard `permit (principal, action, resource);` grants universal access to all principals and actions."));
        }

        // Detect unconditional wildcard forbid: forbid (principal, action, resource);
        if (Regex.IsMatch(cedarPolicies, @"forbid\s*\(\s*principal\s*,\s*action\s*,\s*resource\s*\)\s*;", RegexOptions.Singleline))
        {
            findings.Add(new StaticAnalysisFindingDto(
                "High", "WILDCARD_FORBID_ALL", "(wildcard)",
                "Unconditional wildcard `forbid (principal, action, resource);` shadows every permit rule in this policy set."));
        }

        return findings;
    }

    // =========================================================================
    // 3. Real-Time SIEM & Webhook Streaming
    // =========================================================================
    public async Task<WebhookSinkDto> CreateWebhookSinkAsync(
        string appId,
        CreateWebhookSinkRequest req,
        string actor,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.SiemWebhooks);
        if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.EndpointUrl))
            throw new AuthzValidationException("name and endpointUrl are required.");

        var url = req.EndpointUrl.Trim();
        if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
            !url.StartsWith("simulate://", StringComparison.OrdinalIgnoreCase))
        {
            throw new AuthzValidationException("Webhook endpointUrl must use https:// (or simulate:// for dry-run testing).");
        }

        var sinkId = $"whk_{Guid.NewGuid():N}"[..16];
        var record = new StoredWebhookSink(
            SinkId: sinkId,
            AppId: appId,
            Name: req.Name.Trim(),
            ProviderType: string.IsNullOrWhiteSpace(req.ProviderType) ? "GenericWebhook" : req.ProviderType.Trim(),
            EndpointUrl: url,
            SigningSecret: string.IsNullOrWhiteSpace(req.SigningSecret) ? Guid.NewGuid().ToString("N") : req.SigningSecret.Trim(),
            EventTypes: req.EventTypes is { Count: > 0 } ? req.EventTypes : ["PolicyActivated", "BreakGlassApproved", "AccessReviewRevoked", "ForbidAlert"],
            Enabled: req.Enabled,
            CreatedBy: actor,
            CreatedAtUtc: clock.GetUtcNow());

        await SaveJsonAsync($"ee/webhooks/{appId}/{sinkId}", record, ct);
        return ToPublicSink(record);
    }

    public async Task<IReadOnlyList<WebhookSinkDto>> ListWebhookSinksAsync(string appId, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.SiemWebhooks);
        var list = await ListJsonAsync<StoredWebhookSink>($"ee/webhooks/{appId}/", ct);
        return list.OrderByDescending(s => s.CreatedAtUtc).Select(ToPublicSink).ToList();
    }

    public async Task<bool> DeleteWebhookSinkAsync(string appId, string sinkId, CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.SiemWebhooks);
        var key = $"ee/webhooks/{appId}/{sinkId}";
        if (await ReadJsonAsync<StoredWebhookSink>(key, ct) is null)
            return false;
        await store.DeleteSecretAsync(key, ct);
        return true;
    }

    public async Task<WebhookDeliveryRecordDto> SendTestWebhookAsync(
        string appId,
        string sinkId,
        string eventType,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.SiemWebhooks);
        var sink = await ReadJsonAsync<StoredWebhookSink>($"ee/webhooks/{appId}/{sinkId}", ct)
            ?? throw new KeyNotFoundException($"Webhook sink '{sinkId}' not found.");

        return await DeliverToSinkAsync(sink, string.IsNullOrWhiteSpace(eventType) ? "TestEvent" : eventType, new
        {
            appId,
            eventType = string.IsNullOrWhiteSpace(eventType) ? "TestEvent" : eventType,
            timestampUtc = clock.GetUtcNow(),
            source = "Sentinel.Enterprise.SIEM"
        }, ct);
    }

    public async Task<IReadOnlyList<WebhookDeliveryRecordDto>> ListWebhookDeliveriesAsync(
        string appId,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.SiemWebhooks);
        var list = await ListJsonAsync<WebhookDeliveryRecordDto>($"ee/webhook-deliveries/{appId}/", ct);
        return list.OrderByDescending(d => d.DeliveredAtUtc).Take(50).ToList();
    }

    public async Task EmitEventBestEffortAsync(string appId, string eventType, object payload, CancellationToken ct = default)
    {
        if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SiemWebhooks))
            return;

        var sinks = await ListJsonAsync<StoredWebhookSink>($"ee/webhooks/{appId}/", ct);
        foreach (var sink in sinks.Where(s => s.Enabled && (s.EventTypes.Contains("*") || s.EventTypes.Contains(eventType, StringComparer.OrdinalIgnoreCase))))
        {
            try
            {
                await DeliverToSinkAsync(sink, eventType, payload, ct);
            }
            catch
            {
                // Best-effort SIEM emission never blocks core control plane operations
            }
        }
    }

    private async Task<WebhookDeliveryRecordDto> DeliverToSinkAsync(
        StoredWebhookSink sink,
        string eventType,
        object payload,
        CancellationToken ct)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.siem.deliver", ActivityKind.Client);
        activity?.SetTag("sentinel.app_id", sink.AppId);
        activity?.SetTag("sentinel.ee.webhook_id", sink.SinkId);
        activity?.SetTag("sentinel.ee.event_type", eventType);

        var bodyJson = JsonSerializer.Serialize(payload, JsonOpts);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(sink.SigningSecret));
        var sig = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(bodyJson))).ToLowerInvariant();
        var deliveryId = $"dlv_{Guid.NewGuid():N}"[..16];
        var now = clock.GetUtcNow();

        WebhookDeliveryRecordDto record;
        if (sink.EndpointUrl.StartsWith("simulate://", StringComparison.OrdinalIgnoreCase))
        {
            record = new WebhookDeliveryRecordDto(deliveryId, sink.SinkId, eventType, "Simulated", 200, null, sig, now);
        }
        else
        {
            try
            {
                using var msg = new HttpRequestMessage(HttpMethod.Post, sink.EndpointUrl)
                {
                    Content = new StringContent(bodyJson, Encoding.UTF8, "application/json")
                };
                msg.Headers.Add("X-Sentinel-Event", eventType);
                msg.Headers.Add("X-Sentinel-Signature-256", $"sha256={sig}");
                if (!string.IsNullOrWhiteSpace(Activity.Current?.Id))
                {
                    msg.Headers.TryAddWithoutValidation("traceparent", Activity.Current.Id);
                }
                using var resp = await WebhookHttp.SendAsync(msg, ct);
                record = new WebhookDeliveryRecordDto(
                    deliveryId, sink.SinkId, eventType,
                    resp.IsSuccessStatusCode ? "Delivered" : "Failed",
                    (int)resp.StatusCode,
                    resp.IsSuccessStatusCode ? null : resp.ReasonPhrase,
                    sig, now);
            }
            catch (Exception ex)
            {
                record = new WebhookDeliveryRecordDto(deliveryId, sink.SinkId, eventType, "Failed", null, ex.Message, sig, now);
            }
        }

        activity?.SetTag("sentinel.ee.delivery_status", record.Status);
        if (record.HttpStatusCode is not null)
            activity?.SetTag("http.response.status_code", record.HttpStatusCode.Value);
        SentinelTelemetry.EnterpriseSiemDeliveriesCounter.Add(1,
            new KeyValuePair<string, object?>("sentinel.app_id", sink.AppId),
            new KeyValuePair<string, object?>("sentinel.ee.event_type", eventType),
            new KeyValuePair<string, object?>("sentinel.ee.delivery_status", record.Status));

        await SaveJsonAsync($"ee/webhook-deliveries/{sink.AppId}/{deliveryId}", record, ct);
        return record;
    }

    // =========================================================================
    // 4. Blast-Radius & Least-Privilege Analytics
    // =========================================================================
    public async Task<PrincipalBlastRadiusDto> GetPrincipalBlastRadiusAsync(
        string appId,
        string principalId,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ee.blast_radius.analyze");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.principal_id", principalId);
        EnsureFeature(SentinelFeatures.BlastRadiusAnalytics);
        var now = clock.GetUtcNow();
        var grants = (await store.ListAppRoleGrantsAsync(appId, ct))
            .Where(g => g.Status == "Active" && (g.ExpiresAtUtc is null || g.ExpiresAtUtc > now) &&
                        string.Equals(g.PrincipalId, principalId, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var audit = await store.QueryAuditTrailAsync(appId: appId, category: "PolicyEvaluation", limit: 1000, ct: ct);
        var principalEvents = audit.Events
            .Where(e => e.ActorOrPrincipal.Contains(principalId, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var activeRoles = grants.Select(g => g.RoleId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var observedActions = principalEvents.Select(e => e.Action).Where(a => !string.IsNullOrWhiteSpace(a)).Distinct().Cast<string>().ToList();
        var observedResources = principalEvents.Select(e => e.Resource).Where(r => !string.IsNullOrWhiteSpace(r)).Distinct().Cast<string>().ToList();

        // Any active role that never appeared in observed ALLOW decisions is flagged as potentially unused
        var unusedRoles = principalEvents.Any(e => e.Outcome == "Allow")
            ? activeRoles.Where(r => !principalEvents.Any(e => e.Outcome == "Allow" && (e.Summary.Contains(r, StringComparison.OrdinalIgnoreCase) || e.DeterminingPolicies.Any(dp => dp.Contains(r, StringComparison.OrdinalIgnoreCase))))).ToList()
            : activeRoles;

        return new PrincipalBlastRadiusDto(
            AppId: appId,
            PrincipalId: principalId,
            ActiveRoles: activeRoles,
            PermanentGrantsCount: grants.Count(g => g.ExpiresAtUtc is null),
            TemporaryGrantsCount: grants.Count(g => g.ExpiresAtUtc is not null),
            ObservedDecisionsCount: principalEvents.Count,
            ObservedAllows: principalEvents.Count(e => e.Outcome == "Allow"),
            ObservedDenies: principalEvents.Count(e => e.Outcome == "Deny"),
            ObservedActions: observedActions,
            ObservedResources: observedResources,
            UnusedRoles: unusedRoles);
    }

    public async Task<LeastPrivilegeReportDto> GetLeastPrivilegeReportAsync(
        string appId,
        int lookbackDays = 90,
        CancellationToken ct = default)
    {
        EnsureFeature(SentinelFeatures.BlastRadiusAnalytics);
        var days = Math.Clamp(lookbackDays, 1, 365);
        var now = clock.GetUtcNow();
        var cutoff = now.AddDays(-days);

        var grants = (await store.ListAppRoleGrantsAsync(appId, ct))
            .Where(g => g.Status == "Active" && (g.ExpiresAtUtc is null || g.ExpiresAtUtc > now))
            .ToList();

        var audit = await store.QueryAuditTrailAsync(appId: appId, category: "PolicyEvaluation", limit: 1000, ct: ct);
        var recentAllows = audit.Events
            .Where(e => e.TimestampUtc >= cutoff && e.Outcome == "Allow")
            .ToList();

        var unused = new List<UnusedGrantFindingDto>();
        foreach (var g in grants)
        {
            var wasUsed = recentAllows.Any(e =>
                e.ActorOrPrincipal.Contains(g.PrincipalId, StringComparison.OrdinalIgnoreCase));
            if (!wasUsed)
            {
                unused.Add(new UnusedGrantFindingDto(
                    GrantId: g.GrantId,
                    PrincipalType: g.PrincipalType,
                    PrincipalId: g.PrincipalId,
                    RoleId: g.RoleId,
                    GrantType: g.ExpiresAtUtc is null ? "Permanent" : "Temporary",
                    GrantedAtUtc: g.ValidFromUtc,
                    Recommendation: $"No Allow decisions observed for '{g.PrincipalId}' in the last {days} day(s). Consider revoking role '{g.RoleId}' or converting to JIT."));
            }
        }

        return new LeastPrivilegeReportDto(
            AppId: appId,
            LookbackDays: days,
            TotalActiveGrants: grants.Count,
            UnusedGrantsCount: unused.Count,
            UnusedGrants: unused,
            GeneratedAtUtc: now);
    }

    // =========================================================================
    // Storage Helpers
    // =========================================================================
    private sealed record StoredWebhookSink(
        string SinkId,
        string AppId,
        string Name,
        string ProviderType,
        string EndpointUrl,
        string SigningSecret,
        IReadOnlyList<string> EventTypes,
        bool Enabled,
        string CreatedBy,
        DateTimeOffset CreatedAtUtc);

    private static WebhookSinkDto ToPublicSink(StoredWebhookSink s) =>
        new(s.SinkId, s.AppId, s.Name, s.ProviderType, s.EndpointUrl, !string.IsNullOrEmpty(s.SigningSecret), s.EventTypes, s.Enabled, s.CreatedBy, s.CreatedAtUtc);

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

    private static string Csv(string v) =>
        v.Contains(',') || v.Contains('"') || v.Contains('\n')
            ? $"\"{v.Replace("\"", "\"\"")}\""
            : v;
}
