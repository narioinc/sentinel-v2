using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Application.Services;

/// <summary>
/// Sentinel Agent Mesh Control Plane Service (OSS Core).
/// Manages per-application AI agent registries, inter-agent authorization edges,
/// global safety guardrails, deterministic Cedar compilation, live Explain simulation,
/// 1-click Agent M2M Key issuance, Quarantine/Suspend, and sentinel-proxy YAML export.
/// Automatically integrates with EE 4-Eyes Approval when enabled on the application.
/// </summary>
public sealed class AgentMeshService(
    IAuthzStore store,
    PolicyLifecycleService lifecycle,
    IAuthorizationEngine engine,
    AppKeyManagementService keyService,
    IPolicyGovernanceService governance,
    ISentinelEditionInfo editionInfo,
    TimeProvider clock)
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private sealed record StoredAgentMesh(
        string AppId,
        string PolicyId,
        int? LastCompiledVersion,
        bool HasUnpublishedChanges,
        List<AgentNodeDto> Agents,
        List<AgentMeshRuleDto> Rules,
        AgentMeshGuardrailsDto Guardrails,
        DateTimeOffset UpdatedAtUtc);

    public async Task<AgentMeshStateDto> GetMeshAsync(string appId, CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        return ToStateDto(app, stored);
    }

    public async Task<AgentNodeDto> UpsertAgentAsync(
        string appId,
        UpsertAgentNodeRequest req,
        string actor,
        CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        if (string.IsNullOrWhiteSpace(req.AgentId))
            throw new AuthzValidationException("Agent 'agentId' is required.");
        if (string.IsNullOrWhiteSpace(req.DisplayName))
            throw new AuthzValidationException("Agent 'displayName' is required.");

        var tier = NormalizeAllowed(req.Tier, AgentMeshCedarCompiler.SupportedTiers, "specialist", "tier");
        var protocol = NormalizeAllowed(req.Protocol, AgentMeshCedarCompiler.SupportedProtocols, "a2a", "protocol");
        var trust = NormalizeAllowed(req.TrustLevel, AgentMeshCedarCompiler.SupportedTrustLevels, "internal", "trustLevel");
        var identityMode = NormalizeAllowed(req.IdentityMode, AgentMeshCedarCompiler.SupportedIdentityModes, "sentinel_m2m_key", "identityMode");
        var status = string.Equals(req.Status, "suspended", StringComparison.OrdinalIgnoreCase) ? "suspended" : "active";

        var agentId = req.AgentId.Trim();
        var principalId = string.IsNullOrWhiteSpace(req.PrincipalId) ? agentId : req.PrincipalId.Trim();
        var interfaces = (req.Interfaces ?? [])
            .Where(i => !string.IsNullOrWhiteSpace(i.Name))
            .Select(i => new AgentInterfaceDto(
                Name: i.Name.Trim(),
                Protocol: string.IsNullOrWhiteSpace(i.Protocol) ? protocol : i.Protocol.Trim().ToLowerInvariant(),
                HasExternalSideEffects: i.HasExternalSideEffects,
                Sensitivity: string.IsNullOrWhiteSpace(i.Sensitivity) ? "low" : i.Sensitivity.Trim().ToLowerInvariant(),
                Description: i.Description?.Trim()))
            .ToList();

        var stored = await LoadOrInitAsync(app.AppId, ct);
        var now = clock.GetUtcNow();
        var existingIdx = stored.Agents.FindIndex(a => string.Equals(a.AgentId, agentId, StringComparison.Ordinal));

        var existing = existingIdx >= 0 ? stored.Agents[existingIdx] : null;
        var node = new AgentNodeDto(
            AgentId: agentId,
            DisplayName: req.DisplayName.Trim(),
            Description: req.Description?.Trim(),
            Tier: tier,
            Protocol: protocol,
            TrustLevel: trust,
            Status: status,
            IdentityMode: identityMode,
            PrincipalId: principalId,
            M2mKeyId: existing?.M2mKeyId,
            M2mKeyPrefix: existing?.M2mKeyPrefix,
            Interfaces: interfaces,
            Tags: req.Tags,
            CreatedAtUtc: existing?.CreatedAtUtc ?? now,
            UpdatedAtUtc: now);

        if (existingIdx >= 0)
            stored.Agents[existingIdx] = node;
        else
            stored.Agents.Add(node);

        await SaveAsync(stored with { HasUnpublishedChanges = true, UpdatedAtUtc = now }, ct);
        return node;
    }

    public async Task<AgentNodeDto> UpdateAgentStatusAsync(
        string appId,
        string agentId,
        string status,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.quarantine");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.agent.id", agentId);
        activity?.SetTag("sentinel.agent.status", status);
        activity?.SetTag("sentinel.actor", actor);

        var app = await RequireAppAsync(appId, ct);
        var normalized = status.Trim().ToLowerInvariant();
        if (normalized is not ("active" or "suspended"))
            throw new AuthzValidationException("Agent status must be 'active' or 'suspended'.");

        var stored = await LoadOrInitAsync(app.AppId, ct);
        var idx = stored.Agents.FindIndex(a => string.Equals(a.AgentId, agentId, StringComparison.Ordinal));
        if (idx < 0)
            throw new KeyNotFoundException($"Agent '{agentId}' is not registered in application '{appId}'.");

        var now = clock.GetUtcNow();
        var updated = stored.Agents[idx] with { Status = normalized, UpdatedAtUtc = now };
        stored.Agents[idx] = updated;
        await SaveAsync(stored with { HasUnpublishedChanges = true, UpdatedAtUtc = now }, ct);
        return updated;
    }

    public async Task DeleteAgentAsync(string appId, string agentId, string actor, CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var removed = stored.Agents.RemoveAll(a => string.Equals(a.AgentId, agentId, StringComparison.Ordinal));
        if (removed == 0)
            throw new KeyNotFoundException($"Agent '{agentId}' is not registered in application '{appId}'.");

        var now = clock.GetUtcNow();
        await SaveAsync(stored with { HasUnpublishedChanges = true, UpdatedAtUtc = now }, ct);
    }

    public async Task<IssueAgentKeyResponse> IssueAgentKeyAsync(
        string appId,
        string agentId,
        IssueAgentKeyRequest req,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.issue_key");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.agent.id", agentId);
        activity?.SetTag("sentinel.actor", actor);

        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var idx = stored.Agents.FindIndex(a => string.Equals(a.AgentId, agentId, StringComparison.Ordinal));
        if (idx < 0)
            throw new KeyNotFoundException($"Agent '{agentId}' is not registered in application '{appId}'.");

        var keyName = string.IsNullOrWhiteSpace(req.Name) ? $"Agent M2M Key ({agentId})" : req.Name.Trim();
        var created = await keyService.CreateKeyAsync(
            app.AppId,
            new CreateAppKeyRequest(
                Name: keyName,
                LifetimeMinutes: req.LifetimeMinutes,
                Scope: "AuthorizeOnly"),
            actor,
            ct);

        var now = clock.GetUtcNow();
        stored.Agents[idx] = stored.Agents[idx] with
        {
            IdentityMode = "sentinel_m2m_key",
            M2mKeyId = created.Metadata.KeyId,
            M2mKeyPrefix = created.Metadata.KeyPrefix,
            UpdatedAtUtc = now
        };
        await SaveAsync(stored with { UpdatedAtUtc = now }, ct);

        return new IssueAgentKeyResponse(
            AgentId: agentId,
            KeyId: created.Metadata.KeyId,
            KeyPrefix: created.Metadata.KeyPrefix,
            PlainTextKey: created.PlainTextKey,
            ExpiresAtUtc: created.Metadata.ExpiresAtUtc);
    }

    public async Task<AgentMeshRuleDto> UpsertRuleAsync(
        string appId,
        UpsertAgentMeshRuleRequest req,
        string actor,
        CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        if (string.IsNullOrWhiteSpace(req.Name))
            throw new AuthzValidationException("Rule 'name' is required.");
        if (string.IsNullOrWhiteSpace(req.SourceId))
            throw new AuthzValidationException("Rule 'sourceId' is required.");

        var effect = string.Equals(req.Effect, "forbid", StringComparison.OrdinalIgnoreCase) ? "forbid" : "permit";
        var sourceType = string.Equals(req.SourceType, "tier", StringComparison.OrdinalIgnoreCase) ? "tier" : "agent";
        if (sourceType == "tier" && !AgentMeshCedarCompiler.SupportedTiers.Contains(req.SourceId.Trim().ToLowerInvariant()))
            throw new AuthzValidationException($"Invalid tier '{req.SourceId}'. Allowed: {string.Join(", ", AgentMeshCedarCompiler.SupportedTiers)}.");

        var actions = (req.Actions is { Count: > 0 } ? req.Actions : ["order_work", "get_update", "check_completion"])
            .Select(a => a.Trim())
            .Where(a => !string.IsNullOrEmpty(a))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var unknownActions = actions.Where(a => !AgentMeshCedarCompiler.SupportedActions.Contains(a, StringComparer.Ordinal)).ToList();
        if (unknownActions.Count > 0)
            throw new AuthzValidationException($"Unsupported agent actions: {string.Join(", ", unknownActions)}.");

        var targetInterfaces = (req.TargetInterfaces is { Count: > 0 } ? req.TargetInterfaces : ["*"])
            .Select(i => i.Trim())
            .Where(i => !string.IsNullOrEmpty(i))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var stored = await LoadOrInitAsync(app.AppId, ct);
        var now = clock.GetUtcNow();
        var ruleId = string.IsNullOrWhiteSpace(req.RuleId)
            ? $"amr_{Guid.NewGuid():N}"[..16]
            : req.RuleId.Trim();

        var idx = stored.Rules.FindIndex(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        var existing = idx >= 0 ? stored.Rules[idx] : null;

        var rule = new AgentMeshRuleDto(
            RuleId: ruleId,
            Name: req.Name.Trim(),
            Description: req.Description?.Trim(),
            Effect: effect,
            SourceType: sourceType,
            SourceId: sourceType == "tier" ? req.SourceId.Trim().ToLowerInvariant() : req.SourceId.Trim(),
            TargetAgentId: string.IsNullOrWhiteSpace(req.TargetAgentId) ? "*" : req.TargetAgentId.Trim(),
            TargetInterfaces: targetInterfaces,
            Actions: actions,
            Conditions: req.Conditions ?? new AgentMeshRuleConditionsDto(),
            CreatedAtUtc: existing?.CreatedAtUtc ?? now,
            UpdatedAtUtc: now);

        if (idx >= 0)
            stored.Rules[idx] = rule;
        else
            stored.Rules.Add(rule);

        await SaveAsync(stored with { HasUnpublishedChanges = true, UpdatedAtUtc = now }, ct);
        return rule;
    }

    public async Task DeleteRuleAsync(string appId, string ruleId, string actor, CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var removed = stored.Rules.RemoveAll(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        if (removed == 0)
            throw new KeyNotFoundException($"Agent mesh rule '{ruleId}' was not found.");

        var now = clock.GetUtcNow();
        await SaveAsync(stored with { HasUnpublishedChanges = true, UpdatedAtUtc = now }, ct);
    }

    public async Task<AgentMeshGuardrailsDto> UpdateGuardrailsAsync(
        string appId,
        AgentMeshGuardrailsDto guardrails,
        string actor,
        CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        if (guardrails.MaxGlobalDelegationDepth is < 0 or > 20)
            throw new AuthzValidationException("MaxGlobalDelegationDepth must be between 0 and 20.");

        var stored = await LoadOrInitAsync(app.AppId, ct);
        var now = clock.GetUtcNow();
        await SaveAsync(stored with
        {
            Guardrails = guardrails,
            HasUnpublishedChanges = true,
            UpdatedAtUtc = now
        }, ct);

        return guardrails;
    }

    public async Task<CompileAgentMeshResponse> CompileAsync(
        string appId,
        string? policyId = null,
        CancellationToken ct = default)
    {
        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var targetPolicyId = AuthzScopes.NormalizePolicyId(policyId ?? stored.PolicyId);
        var state = ToStateDto(app, stored);
        var compiled = AgentMeshCedarCompiler.Compile(app.Namespace, state);

        string? activePolicies = null;
        if (app.ActiveVersion > 0)
        {
            var activeVer = await store.GetPolicyVersionAsync(app.AppId, app.ActiveVersion, ct, targetPolicyId);
            activePolicies = activeVer?.PoliciesSource;
        }

        return new CompileAgentMeshResponse(
            AppId: app.AppId,
            Namespace: app.Namespace,
            PolicyId: targetPolicyId,
            Schema: compiled.Schema,
            Policies: compiled.Policies,
            ActivePolicies: activePolicies,
            RegisteredAgents: stored.Agents.Count,
            ActiveRules: stored.Rules.Count,
            GuardrailRules: compiled.GuardrailCount,
            Warnings: compiled.Warnings);
    }

    public async Task<PublishAgentMeshResponse> PublishAsync(
        string appId,
        PublishAgentMeshRequest req,
        string actor,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.publish");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.actor", actor);

        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var targetPolicyId = AuthzScopes.NormalizePolicyId(req.PolicyId ?? stored.PolicyId);
        var state = ToStateDto(app, stored);
        var compiled = AgentMeshCedarCompiler.Compile(app.Namespace, state);

        var notes = string.IsNullOrWhiteSpace(req.ChangeNotes)
            ? $"Sentinel Agent Mesh publish ({stored.Agents.Count} agents, {stored.Rules.Count} rules)"
            : req.ChangeNotes.Trim();

        var bundleReq = new PublishPolicyBundleRequest(
            Schema: compiled.Schema,
            Policies: compiled.Policies,
            ChangeNotes: notes);

        var checksum = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{compiled.Schema.Trim()}\n---\n{compiled.Policies.Trim()}")));

        var published = await lifecycle.PublishBundleAsync(app.AppId, bundleReq, actor, ct, targetPolicyId);
        var now = clock.GetUtcNow();

        // Respect Enterprise 4-Eyes Approval Workflow when enabled on this application
        if (editionInfo.IsFeatureEnabled(SentinelFeatures.FourEyesApproval))
        {
            var govSettings = await governance.GetGovernanceSettingsAsync(app.AppId, ct);
            if (govSettings.RequireFourEyesApproval)
            {
                var approval = await governance.SubmitApprovalRequestAsync(
                    app.AppId,
                    targetPolicyId,
                    published.AssignedVersion,
                    new CreatePolicyApprovalRequest(Reason: notes),
                    actor,
                    ct);

                await SaveAsync(stored with
                {
                    PolicyId = targetPolicyId,
                    LastCompiledVersion = (int)published.AssignedVersion,
                    HasUnpublishedChanges = false,
                    UpdatedAtUtc = now
                }, ct);

                activity?.SetTag("sentinel.policy_version", (int)published.AssignedVersion);
                activity?.SetTag("sentinel.agent_mesh.four_eyes_pending", true);

                return new PublishAgentMeshResponse(
                    AppId: app.AppId,
                    PolicyId: targetPolicyId,
                    Status: "PendingApproval",
                    AssignedVersion: (int)published.AssignedVersion,
                    ChangeRequestId: approval.ApprovalId,
                    ChecksumSha256: published.ChecksumSha256,
                    Schema: compiled.Schema,
                    Policies: compiled.Policies);
            }
        }

        await SaveAsync(stored with
        {
            PolicyId = targetPolicyId,
            LastCompiledVersion = (int)published.AssignedVersion,
            HasUnpublishedChanges = false,
            UpdatedAtUtc = now
        }, ct);

        activity?.SetTag("sentinel.policy_version", (int)published.AssignedVersion);
        activity?.SetTag("sentinel.agent_mesh.four_eyes_pending", false);

        return new PublishAgentMeshResponse(
            AppId: app.AppId,
            PolicyId: targetPolicyId,
            Status: "Published",
            AssignedVersion: (int)published.AssignedVersion,
            ChangeRequestId: null,
            ChecksumSha256: published.ChecksumSha256,
            Schema: compiled.Schema,
            Policies: compiled.Policies);
    }

    public async Task<SimulateAgentCallResponse> SimulateCallAsync(
        string appId,
        SimulateAgentCallRequest req,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.simulate_call");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.agent.caller_id", req.CallingAgentId);
        activity?.SetTag("sentinel.agent.target_id", req.TargetAgentId);
        activity?.SetTag("sentinel.action", req.Action);
        activity?.SetTag("sentinel.agent.delegation_depth", req.DelegationDepth);
        activity?.SetTag("sentinel.agent.hitl_approved", req.HitlApproved);
        activity?.SetTag("sentinel.agent.origin_role", req.OriginRole);

        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var state = ToStateDto(app, stored);
        var compiled = AgentMeshCedarCompiler.Compile(app.Namespace, state);

        var caller = stored.Agents.FirstOrDefault(a => string.Equals(a.AgentId, req.CallingAgentId, StringComparison.Ordinal));
        var target = stored.Agents.FirstOrDefault(a => string.Equals(a.AgentId, req.TargetAgentId, StringComparison.Ordinal));

        var ifaceName = !string.IsNullOrWhiteSpace(req.TargetInterface)
            ? req.TargetInterface.Trim()
            : target?.Interfaces.FirstOrDefault()?.Name ?? "default";
        var ifaceMeta = target?.Interfaces.FirstOrDefault(i => string.Equals(i.Name, ifaceName, StringComparison.Ordinal));

        var callerTenant = string.IsNullOrWhiteSpace(req.TenantId) ? "tenant_default" : req.TenantId.Trim();
        var targetTenant = string.IsNullOrWhiteSpace(req.TargetTenantId) ? callerTenant : req.TargetTenantId.Trim();
        var callerWorkflow = req.WorkflowId ?? "";
        var targetWorkflow = req.TargetWorkflowId ?? callerWorkflow;

        var resourceId = $"{req.TargetAgentId}/{ifaceName}";
        var callerTier = caller?.Tier ?? "external";
        var callerTrust = caller?.TrustLevel ?? "untrusted";
        var callerStatus = caller?.Status ?? "active";

        var diagnostics = new List<string>();
        if (caller is null)
            diagnostics.Add($"Calling agent '{req.CallingAgentId}' is not registered in this mesh.");
        if (target is null)
            diagnostics.Add($"Target agent '{req.TargetAgentId}' is not registered in this mesh.");
        if (req.AgentChain is { Count: > 0 } &&
            req.AgentChain.Contains(req.TargetAgentId, StringComparer.Ordinal))
        {
            diagnostics.Add($"Cycle detected in agent_chain: '{req.TargetAgentId}' already appeared earlier in the chain.");
        }

        var entities = new List<EntityInputDto>
        {
            new(
                Type: "AgentGroup",
                Id: $"tier:{callerTier}",
                Parents: [],
                Attributes: new Dictionary<string, object?>()),
            new(
                Type: "Agent",
                Id: req.CallingAgentId,
                Parents: [new EntityRefDto("AgentGroup", $"tier:{callerTier}")],
                Attributes: new Dictionary<string, object?>
                {
                    ["agent_id"] = req.CallingAgentId,
                    ["tenant_id"] = callerTenant,
                    ["tier"] = callerTier,
                    ["trust_level"] = callerTrust,
                    ["status"] = callerStatus
                }),
            new(
                Type: "AgentInterface",
                Id: resourceId,
                Parents: [],
                Attributes: new Dictionary<string, object?>
                {
                    ["owner_agent_id"] = req.TargetAgentId,
                    ["tenant_id"] = targetTenant,
                    ["interface_name"] = ifaceName,
                    ["protocol"] = ifaceMeta?.Protocol ?? target?.Protocol ?? "a2a",
                    ["has_external_side_effects"] = ifaceMeta?.HasExternalSideEffects ?? false,
                    ["sensitivity"] = ifaceMeta?.Sensitivity ?? "low",
                    ["assigned_workflow_id"] = targetWorkflow
                })
        };

        var context = new Dictionary<string, object?>
        {
            ["workflow_id"] = callerWorkflow,
            ["delegation_depth"] = (long)Math.Max(0, req.DelegationDepth),
            ["origin_role"] = req.OriginRole ?? "",
            ["hitl_approved"] = req.HitlApproved,
            ["delegation_signed"] = req.DelegationSigned
        };

        var explainReq = new ExplainRequest(
            Principal: new PrincipalCheckInputDto("Agent", req.CallingAgentId),
            Action: req.Action,
            Resource: new ResourceCheckInputDto("AgentInterface", resourceId),
            Context: context,
            AdditionalEntities: entities,
            IncludeUnmatchedPolicies: false,
            DraftPolicies: req.UseDraftMesh ? compiled.Policies : null,
            DraftSchema: req.UseDraftMesh ? compiled.Schema : null,
            PolicyId: stored.PolicyId);

        var explained = await engine.ExplainDecisionAsync(app.AppId, explainReq, ct);

        // Enforce cycle protection even when target != immediate caller
        var cycleBlocked = stored.Guardrails.BlockSelfInvocationLoops &&
                           req.AgentChain is { Count: > 0 } &&
                           req.AgentChain.Contains(req.TargetAgentId, StringComparer.Ordinal);

        var finalAllowed = explained.Allowed && !cycleBlocked;
        var matched = explained.DeterminingPolicies.ToList();
        if (cycleBlocked)
            matched.Add("mesh-guardrail-chain-cycle-detected");

        if (!string.IsNullOrWhiteSpace(explained.Summary))
            diagnostics.Add(explained.Summary);

        activity?.SetTag("sentinel.decision", finalAllowed ? "ALLOW" : "DENY");
        activity?.SetTag("sentinel.agent_mesh.cycle_blocked", cycleBlocked);

        return new SimulateAgentCallResponse(
            Decision: finalAllowed ? "ALLOW" : "DENY",
            CallingAgentId: req.CallingAgentId,
            TargetAgentId: req.TargetAgentId,
            Action: req.Action,
            ResourceId: resourceId,
            MatchedPolicyIds: matched,
            Diagnostics: diagnostics,
            UsedCompiledDraft: req.UseDraftMesh);
    }

    public async Task<AgentProxyConfigResponse> GenerateProxyConfigAsync(
        string appId,
        string agentId,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.export_proxy_yaml");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.agent.id", agentId);

        var app = await RequireAppAsync(appId, ct);
        var stored = await LoadOrInitAsync(app.AppId, ct);
        var agent = stored.Agents.FirstOrDefault(a => string.Equals(a.AgentId, agentId, StringComparison.Ordinal))
            ?? throw new KeyNotFoundException($"Agent '{agentId}' is not registered in application '{appId}'.");

        var protoRoute = agent.Protocol switch
        {
            "mcp" => $"""
              - match:
                  path_prefix: "/mcp"
                  methods: ["POST"]
                protocol: mcp
                agent_id: "{agent.AgentId}"
                upstream: "http://127.0.0.1:8080"
                delegation:
                  verify_signature: {stored.Guardrails.RequireSignedDelegationChain.ToString().ToLowerInvariant()}
                  auto_chain_for_unmodified_agents: true
                  hmac_secret_env: "SENTINEL_DELEGATION_SECRET"
            """,
            "a2a" => $"""
              - match:
                  path_prefix: "/a2a"
                  methods: ["POST"]
                protocol: a2a
                agent_id: "{agent.AgentId}"
                upstream: "http://127.0.0.1:8080"
                delegation:
                  verify_signature: {stored.Guardrails.RequireSignedDelegationChain.ToString().ToLowerInvariant()}
                  auto_chain_for_unmodified_agents: true
                  hmac_secret_env: "SENTINEL_DELEGATION_SECRET"
            """,
            _ => $"""
              - match:
                  path_prefix: "/"
                  methods: ["GET", "POST", "PUT", "DELETE"]
                protocol: "{agent.Protocol}"
                agent_id: "{agent.AgentId}"
                upstream: "http://127.0.0.1:8080"
                delegation:
                  verify_signature: {stored.Guardrails.RequireSignedDelegationChain.ToString().ToLowerInvariant()}
                  auto_chain_for_unmodified_agents: true
                  hmac_secret_env: "SENTINEL_DELEGATION_SECRET"
            """
        };

        var identityHint = agent.IdentityMode switch
        {
            "oidc_jwt" => "jwt_bearer # Maps JWT 'sub' claim -> Agent::<principalId>",
            "mtls_spiffe" => "mtls_spiffe # Maps mTLS SAN URI -> Agent::<principalId>",
            _ => "header_api_key # Reads X-Sentinel-Agent-Key or Authorization: Bearer"
        };

        var yaml = $$"""
        # =====================================================================
        # Sentinel Agent Mesh — Auto-Generated sentinel-proxy Sidecar Config
        # Application: {{app.AppId}} (Namespace: {{app.Namespace}})
        # Target Agent: {{agent.AgentId}} ({{agent.DisplayName}})
        # Tier: {{agent.Tier}} | Protocol: {{agent.Protocol}} | Identity: {{agent.IdentityMode}}
        # =====================================================================
        server:
          listen: "0.0.0.0:8443"

        sentinel:
          pdp_url: "${SENTINEL_PDP_URL:-http://sentinel-api:8080}"
          app_id: "{{app.AppId}}"
          policy_id: "{{stored.PolicyId}}"
          api_key_env: "SENTINEL_PROXY_API_KEY"
          fail_closed: true

        identity:
          mode: {{identityHint}}
          principal_type: "Agent"
          agent_id_header: "X-Sentinel-Agent-Id"

        routes:
        {{protoRoute}}
        """;

        return new AgentProxyConfigResponse(
            AgentId: agent.AgentId,
            Protocol: agent.Protocol,
            Format: "yaml",
            Content: yaml);
    }

    private async Task<RegisteredApp> RequireAppAsync(string appId, CancellationToken ct) =>
        await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

    private static string MeshKey(string appId) => $"agent-mesh/{appId}/state";

    private async Task<StoredAgentMesh> LoadOrInitAsync(string appId, CancellationToken ct)
    {
        var env = await store.ReadSecretAsync(MeshKey(appId), ct);
        if (env is not null && env.Metadata.TryGetValue("payload", out var raw))
        {
            var parsed = JsonSerializer.Deserialize<StoredAgentMesh>(raw, JsonOpts);
            if (parsed is not null)
                return parsed;
        }

        return new StoredAgentMesh(
            AppId: appId,
            PolicyId: AuthzScopes.DefaultPolicyId,
            LastCompiledVersion: null,
            HasUnpublishedChanges: false,
            Agents: [],
            Rules: [],
            Guardrails: new AgentMeshGuardrailsDto(),
            UpdatedAtUtc: clock.GetUtcNow());
    }

    private Task SaveAsync(StoredAgentMesh state, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(state, JsonOpts);
        var now = clock.GetUtcNow();
        return store.WriteSecretAsync(MeshKey(state.AppId), new SecretEnvelope(
            KeyPath: MeshKey(state.AppId),
            SecretHash: Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json))),
            Metadata: new Dictionary<string, string> { ["payload"] = json },
            CreatedAtUtc: now,
            ExpiresAtUtc: now.AddYears(10)), ct);
    }

    private static AgentMeshStateDto ToStateDto(RegisteredApp app, StoredAgentMesh stored) =>
        new(
            AppId: app.AppId,
            Namespace: app.Namespace,
            PolicyId: stored.PolicyId,
            LastCompiledVersion: stored.LastCompiledVersion,
            ActivePolicyVersion: (int)app.ActiveVersion,
            HasUnpublishedChanges: stored.HasUnpublishedChanges,
            Agents: stored.Agents,
            Rules: stored.Rules,
            Guardrails: stored.Guardrails,
            UpdatedAtUtc: stored.UpdatedAtUtc);

    private static string NormalizeAllowed(string? value, IReadOnlyList<string> allowed, string fallback, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var norm = value.Trim().ToLowerInvariant();
        if (!allowed.Contains(norm, StringComparer.Ordinal))
            throw new AuthzValidationException($"Invalid {fieldName} '{value}'. Allowed values: {string.Join(", ", allowed)}.");
        return norm;
    }
}
