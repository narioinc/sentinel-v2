using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Engines.Cedar.Compilation;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class AgentMeshUnitTests
{
    private readonly CedarBundleCompiler _cedarCompiler = new();

    private static AgentMeshStateDto BuildSampleMesh(
        AgentMeshGuardrailsDto? guardrails = null,
        IReadOnlyList<AgentNodeDto>? agents = null,
        IReadOnlyList<AgentMeshRuleDto>? rules = null)
    {
        var now = DateTimeOffset.UtcNow;
        agents ??=
        [
            new AgentNodeDto(
                AgentId: "support-orchestrator",
                DisplayName: "Support Orchestrator",
                Description: "Routes customer tickets to specialist agents",
                Tier: "orchestrator",
                Protocol: "a2a",
                TrustLevel: "internal",
                Status: "active",
                IdentityMode: "sentinel_m2m_key",
                PrincipalId: "support-orchestrator",
                M2mKeyId: null,
                M2mKeyPrefix: null,
                Interfaces: [new AgentInterfaceDto("tasks_send", "a2a", false, "low")],
                Tags: null,
                CreatedAtUtc: now,
                UpdatedAtUtc: now),
            new AgentNodeDto(
                AgentId: "billing-agent",
                DisplayName: "Billing Specialist",
                Description: "Handles invoices and refunds via MCP",
                Tier: "specialist",
                Protocol: "mcp",
                TrustLevel: "internal",
                Status: "active",
                IdentityMode: "oidc_jwt",
                PrincipalId: "billing-agent",
                M2mKeyId: null,
                M2mKeyPrefix: null,
                Interfaces:
                [
                    new AgentInterfaceDto("get_invoice", "mcp", false, "medium"),
                    new AgentInterfaceDto("issue_refund", "mcp", true, "critical")
                ],
                Tags: null,
                CreatedAtUtc: now,
                UpdatedAtUtc: now)
        ];

        rules ??=
        [
            new AgentMeshRuleDto(
                RuleId: "r-orch-read-billing",
                Name: "Orchestrators can read billing invoices",
                Description: null,
                Effect: "permit",
                SourceType: "tier",
                SourceId: "orchestrator",
                TargetAgentId: "billing-agent",
                TargetInterfaces: ["get_invoice"],
                Actions: ["invoke_tool", "get_update", "check_completion"],
                Conditions: new AgentMeshRuleConditionsDto(
                    SameTenantOnly: true,
                    WorkflowScoped: true,
                    MaxDelegationDepth: 2,
                    AllowedOriginRoles: ["support_agent", "admin"],
                    RequireHitlApproval: false),
                CreatedAtUtc: now,
                UpdatedAtUtc: now),
            new AgentMeshRuleDto(
                RuleId: "r-orch-refund-hitl",
                Name: "Orchestrator refund requires HITL",
                Description: null,
                Effect: "permit",
                SourceType: "agent",
                SourceId: "support-orchestrator",
                TargetAgentId: "billing-agent",
                TargetInterfaces: ["issue_refund"],
                Actions: ["invoke_tool", "order_work"],
                Conditions: new AgentMeshRuleConditionsDto(
                    SameTenantOnly: true,
                    WorkflowScoped: false,
                    MaxDelegationDepth: 1,
                    AllowedOriginRoles: ["admin"],
                    RequireHitlApproval: true),
                CreatedAtUtc: now,
                UpdatedAtUtc: now)
        ];

        return new AgentMeshStateDto(
            AppId: "app_agent_mesh_test",
            Namespace: "AgentMeshTest",
            PolicyId: "default",
            LastCompiledVersion: null,
            ActivePolicyVersion: 0,
            HasUnpublishedChanges: true,
            Agents: agents,
            Rules: rules,
            Guardrails: guardrails ?? new AgentMeshGuardrailsDto(),
            UpdatedAtUtc: now);
    }

    [Fact]
    public void Compiler_Generates_Valid_Cedar_Schema_And_Policies_That_Pass_CedarBundleCompiler()
    {
        var mesh = BuildSampleMesh();
        var compiled = AgentMeshCedarCompiler.Compile("AgentMeshTest", mesh);

        Assert.Empty(compiled.Warnings);
        Assert.True(compiled.GuardrailCount >= 6);
        Assert.Contains("entity Agent in [AgentGroup]", compiled.Schema);
        Assert.Contains("entity AgentInterface", compiled.Schema);
        Assert.Contains("@id(\"mesh-guardrail-max-delegation-depth\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-guardrail-no-self-loops\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-guardrail-cross-tenant-isolation\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-guardrail-untrusted-side-effects\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-guardrail-signed-delegation\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-rule-r-orch-read-billing\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-rule-r-orch-refund-hitl\")", compiled.Policies);
        Assert.Contains("context.hitl_approved == true", compiled.Policies);

        // Must pass Sentinel's real Cedar validator without errors
        var summary = _cedarCompiler.ValidateAndSummarize("AgentMeshTest", compiled.Schema, compiled.Policies);
        Assert.Equal("AgentMeshTest", summary.Namespace);
        Assert.Contains("AgentMeshTest::Agent", summary.RegisteredEntityTypes);
        Assert.Contains("AgentMeshTest::AgentInterface", summary.RegisteredEntityTypes);
        Assert.Contains("AgentMeshTest::Action::\"order_work\"", summary.RegisteredActions);
        Assert.Contains("AgentMeshTest::Action::\"invoke_tool\"", summary.RegisteredActions);
    }

    [Fact]
    public void Compiler_Emits_Suspended_Target_Forbid_When_Agent_Is_Quarantined()
    {
        var now = DateTimeOffset.UtcNow;
        var mesh = BuildSampleMesh(agents:
        [
            new AgentNodeDto("a1", "A1", null, "orchestrator", "a2a", "internal", "active", "sentinel_m2m_key", "a1", null, null, [], null, now, now),
            new AgentNodeDto("a2", "A2", null, "specialist", "mcp", "internal", "suspended", "sentinel_m2m_key", "a2", null, null, [], null, now, now)
        ], rules: []);

        var compiled = AgentMeshCedarCompiler.Compile("QuarantineNs", mesh);

        Assert.Contains("@id(\"mesh-guardrail-suspended-caller\")", compiled.Policies);
        Assert.Contains("@id(\"mesh-guardrail-suspended-target\")", compiled.Policies);
        Assert.Contains("[\"a2\"].contains(resource.owner_agent_id)", compiled.Policies);
        Assert.Single(compiled.Warnings); // Warns that no rules are defined

        var summary = _cedarCompiler.ValidateAndSummarize("QuarantineNs", compiled.Schema, compiled.Policies);
        Assert.Equal("QuarantineNs", summary.Namespace);
    }

    [Fact]
    public void Compiler_Warns_On_Unregistered_Source_Or_Target_Agents()
    {
        var now = DateTimeOffset.UtcNow;
        var mesh = BuildSampleMesh(rules:
        [
            new AgentMeshRuleDto(
                RuleId: "r-ghost",
                Name: "Ghost Rule",
                Description: null,
                Effect: "permit",
                SourceType: "agent",
                SourceId: "ghost-caller",
                TargetAgentId: "ghost-target",
                TargetInterfaces: ["*"],
                Actions: ["order_work"],
                Conditions: new AgentMeshRuleConditionsDto(),
                CreatedAtUtc: now,
                UpdatedAtUtc: now)
        ]);

        var compiled = AgentMeshCedarCompiler.Compile("AgentMeshTest", mesh);

        Assert.Equal(2, compiled.Warnings.Count);
        Assert.Contains(compiled.Warnings, w => w.Contains("ghost-caller"));
        Assert.Contains(compiled.Warnings, w => w.Contains("ghost-target"));
    }

    [Fact]
    public void Compiler_Respects_Disabled_Guardrails_And_Forbid_Rules()
    {
        var now = DateTimeOffset.UtcNow;
        var guardrails = new AgentMeshGuardrailsDto(
            MaxGlobalDelegationDepth: 0,
            BlockSelfInvocationLoops: false,
            BlockCrossTenantCalls: false,
            BlockUntrustedSideEffects: false,
            RequireSignedDelegationChain: false,
            DefaultDenyUnregisteredAgents: false);

        var mesh = BuildSampleMesh(guardrails: guardrails, rules:
        [
            new AgentMeshRuleDto(
                RuleId: "r-explicit-deny",
                Name: "Explicitly forbid cancel_work",
                Description: null,
                Effect: "forbid",
                SourceType: "tier",
                SourceId: "external",
                TargetAgentId: "*",
                TargetInterfaces: ["*"],
                Actions: ["cancel_work"],
                Conditions: new AgentMeshRuleConditionsDto(SameTenantOnly: false),
                CreatedAtUtc: now,
                UpdatedAtUtc: now)
        ]);

        var compiled = AgentMeshCedarCompiler.Compile("AgentMeshTest", mesh);

        Assert.Equal(1, compiled.GuardrailCount); // Only suspended-caller guardrail remains
        Assert.DoesNotContain("mesh-guardrail-max-delegation-depth", compiled.Policies);
        Assert.DoesNotContain("mesh-guardrail-no-self-loops", compiled.Policies);
        Assert.Contains("forbid (", compiled.Policies);
        Assert.Contains("AgentGroup::\"tier:external\"", compiled.Policies);

        _cedarCompiler.ValidateAndSummarize("AgentMeshTest", compiled.Schema, compiled.Policies);
    }
}
