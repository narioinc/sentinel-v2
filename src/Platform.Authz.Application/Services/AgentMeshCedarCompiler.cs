using System.Text;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Application.Services;

/// <summary>
/// Deterministically compiles a Sentinel Agent Mesh model (Agents, Rules, Guardrails)
/// into a strongly-typed Cedar schema and annotated Cedar policy set.
/// Zero parallel policy engine — compiled output is standard Sentinel Cedar.
/// </summary>
public static class AgentMeshCedarCompiler
{
    public static readonly IReadOnlyList<string> SupportedActions =
    [
        "order_work",
        "get_update",
        "check_completion",
        "cancel_work",
        "invoke_tool",
        "read_resource",
        "get_prompt",
        "list_capabilities"
    ];

    public static readonly IReadOnlyList<string> SupportedTiers =
    [
        "orchestrator",
        "specialist",
        "worker",
        "external"
    ];

    public static readonly IReadOnlyList<string> SupportedProtocols =
    [
        "a2a",
        "mcp",
        "http",
        "grpc"
    ];

    public static readonly IReadOnlyList<string> SupportedTrustLevels =
    [
        "internal",
        "partner",
        "untrusted"
    ];

    public static readonly IReadOnlyList<string> SupportedIdentityModes =
    [
        "sentinel_m2m_key",
        "oidc_jwt",
        "mtls_spiffe"
    ];

    public sealed record CompiledAgentMesh(
        string Schema,
        string Policies,
        int GuardrailCount,
        IReadOnlyList<string> Warnings);

    public static CompiledAgentMesh Compile(string appNamespace, AgentMeshStateDto mesh)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.agent_mesh.compile_cedar");
        var ns = string.IsNullOrWhiteSpace(appNamespace) ? "AgentMesh" : appNamespace.Trim();
        var warnings = new List<string>();

        var schema = BuildSchema(ns);
        var (policies, guardrailCount) = BuildPolicies(ns, mesh, warnings);

        activity?.SetTag("sentinel.namespace", ns);
        activity?.SetTag("sentinel.agent_mesh.agent_count", mesh.Agents.Count);
        activity?.SetTag("sentinel.agent_mesh.rule_count", mesh.Rules.Count);
        activity?.SetTag("sentinel.agent_mesh.guardrail_count", guardrailCount);
        activity?.SetTag("sentinel.agent_mesh.compiled_bytes", schema.Length + policies.Length);

        return new CompiledAgentMesh(schema, policies, guardrailCount, warnings);
    }

    private static string BuildSchema(string ns)
    {
        var actionList = string.Join(", ", SupportedActions.Select(a => $"\"{a}\""));
        return $$"""
        namespace {{ns}} {
          entity AgentGroup;
          entity Agent in [AgentGroup] {
            agent_id: String,
            tenant_id: String,
            tier: String,
            trust_level: String,
            status: String
          };
          entity AgentInterface {
            owner_agent_id: String,
            tenant_id: String,
            interface_name: String,
            protocol: String,
            has_external_side_effects: Bool,
            sensitivity: String,
            assigned_workflow_id: String
          };

          action {{actionList}} appliesTo {
            principal: [Agent],
            resource: [AgentInterface],
            context: {
              workflow_id: String,
              delegation_depth: Long,
              origin_role: String,
              hitl_approved: Bool,
              delegation_signed: Bool
            }
          };
        }
        """;
    }

    private static (string Policies, int GuardrailCount) BuildPolicies(
        string ns,
        AgentMeshStateDto mesh,
        List<string> warnings)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"// ==========================================================================");
        sb.AppendLine($"// Sentinel Agent Mesh — Auto-Compiled Cedar Policy Set ({ns})");
        sb.AppendLine($"// Agents: {mesh.Agents.Count} | Rules: {mesh.Rules.Count}");
        sb.AppendLine($"// ==========================================================================");
        sb.AppendLine();

        var guardrails = mesh.Guardrails ?? new AgentMeshGuardrailsDto();
        var guardrailCount = 0;

        // 1. Always block suspended/quarantined agents (both inbound and outbound)
        sb.AppendLine("@id(\"mesh-guardrail-suspended-caller\")");
        sb.AppendLine("forbid (");
        sb.AppendLine($"  principal is {ns}::Agent,");
        sb.AppendLine("  action,");
        sb.AppendLine($"  resource is {ns}::AgentInterface");
        sb.AppendLine(") when {");
        sb.AppendLine("  principal.status == \"suspended\"");
        sb.AppendLine("};");
        sb.AppendLine();
        guardrailCount++;

        var suspendedAgents = mesh.Agents
            .Where(a => string.Equals(a.Status, "suspended", StringComparison.OrdinalIgnoreCase))
            .Select(a => EscapeCedar(a.AgentId))
            .ToList();
        if (suspendedAgents.Count > 0)
        {
            var suspendedSet = string.Join(", ", suspendedAgents.Select(id => $"\"{id}\""));
            sb.AppendLine("@id(\"mesh-guardrail-suspended-target\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine($"  [{suspendedSet}].contains(resource.owner_agent_id)");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 2. Global Delegation Depth Cap
        if (guardrails.MaxGlobalDelegationDepth > 0)
        {
            sb.AppendLine("@id(\"mesh-guardrail-max-delegation-depth\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine($"  context.delegation_depth > {guardrails.MaxGlobalDelegationDepth}");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 3. Anti-Loop (No Self-Invocation)
        if (guardrails.BlockSelfInvocationLoops)
        {
            sb.AppendLine("@id(\"mesh-guardrail-no-self-loops\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine("  principal.agent_id == resource.owner_agent_id");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 4. Cross-Tenant Isolation
        if (guardrails.BlockCrossTenantCalls)
        {
            sb.AppendLine("@id(\"mesh-guardrail-cross-tenant-isolation\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine("  principal.tenant_id != resource.tenant_id");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 5. Block Untrusted Agents from External Side Effects
        if (guardrails.BlockUntrustedSideEffects)
        {
            sb.AppendLine("@id(\"mesh-guardrail-untrusted-side-effects\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine("  principal.trust_level == \"untrusted\" &&");
            sb.AppendLine("  resource.has_external_side_effects == true");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 6. Require Cryptographically Signed Delegation Chain for Multi-Hop Calls
        if (guardrails.RequireSignedDelegationChain)
        {
            sb.AppendLine("@id(\"mesh-guardrail-signed-delegation\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine("  context.delegation_depth > 0 &&");
            sb.AppendLine("  context.delegation_signed == false");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        // 7. Default-Deny Unregistered Agents (when agents are registered)
        if (guardrails.DefaultDenyUnregisteredAgents && mesh.Agents.Count > 0)
        {
            var registeredSet = string.Join(", ", mesh.Agents.Select(a => $"\"{EscapeCedar(a.AgentId)}\""));
            sb.AppendLine("@id(\"mesh-guardrail-registered-agents-only\")");
            sb.AppendLine("forbid (");
            sb.AppendLine($"  principal is {ns}::Agent,");
            sb.AppendLine("  action,");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            sb.AppendLine(") when {");
            sb.AppendLine($"  !([{registeredSet}].contains(principal.agent_id))");
            sb.AppendLine("};");
            sb.AppendLine();
            guardrailCount++;
        }

        if (mesh.Rules.Count == 0)
        {
            warnings.Add("No inter-agent authorization rules are defined yet. All inter-agent calls will be denied by default.");
        }

        var agentLookup = mesh.Agents.ToDictionary(a => a.AgentId, StringComparer.Ordinal);

        // 8. Emit User-Defined Agent Mesh Rules
        foreach (var rule in mesh.Rules)
        {
            var effect = string.Equals(rule.Effect, "forbid", StringComparison.OrdinalIgnoreCase)
                ? "forbid"
                : "permit";
            var ruleId = SanitizePolicyId(rule.RuleId);

            if (string.Equals(rule.SourceType, "agent", StringComparison.OrdinalIgnoreCase) &&
                !agentLookup.ContainsKey(rule.SourceId))
            {
                warnings.Add($"Rule '{rule.Name}' references unregistered source agent '{rule.SourceId}'.");
            }
            if (rule.TargetAgentId != "*" && !agentLookup.ContainsKey(rule.TargetAgentId))
            {
                warnings.Add($"Rule '{rule.Name}' references unregistered target agent '{rule.TargetAgentId}'.");
            }

            var principalClause = string.Equals(rule.SourceType, "tier", StringComparison.OrdinalIgnoreCase)
                ? $"principal in {ns}::AgentGroup::\"tier:{EscapeCedar(rule.SourceId)}\""
                : $"principal == {ns}::Agent::\"{EscapeCedar(rule.SourceId)}\"";

            var actions = (rule.Actions is { Count: > 0 } ? rule.Actions : SupportedActions)
                .Where(a => SupportedActions.Contains(a, StringComparer.Ordinal))
                .Distinct(StringComparer.Ordinal)
                .ToList();

            string actionClause = actions.Count switch
            {
                0 => "action",
                1 => $"action == {ns}::Action::\"{EscapeCedar(actions[0])}\"",
                _ => $"action in [{string.Join(", ", actions.Select(a => $"{ns}::Action::\"{EscapeCedar(a)}\""))}]"
            };

            var conditions = new List<string>();
            var cond = rule.Conditions ?? new AgentMeshRuleConditionsDto();

            if (!string.IsNullOrWhiteSpace(rule.TargetAgentId) && rule.TargetAgentId != "*")
            {
                conditions.Add($"resource.owner_agent_id == \"{EscapeCedar(rule.TargetAgentId)}\"");
            }

            var targetInterfaces = (rule.TargetInterfaces ?? [])
                .Where(i => !string.IsNullOrWhiteSpace(i) && i != "*")
                .Distinct(StringComparer.Ordinal)
                .ToList();

            if (targetInterfaces.Count == 1)
            {
                conditions.Add($"resource.interface_name == \"{EscapeCedar(targetInterfaces[0])}\"");
            }
            else if (targetInterfaces.Count > 1)
            {
                var set = string.Join(", ", targetInterfaces.Select(i => $"\"{EscapeCedar(i)}\""));
                conditions.Add($"[{set}].contains(resource.interface_name)");
            }

            if (cond.SameTenantOnly)
            {
                conditions.Add("principal.tenant_id == resource.tenant_id");
            }

            if (cond.WorkflowScoped)
            {
                conditions.Add("context.workflow_id != \"\" && context.workflow_id == resource.assigned_workflow_id");
            }

            if (cond.MaxDelegationDepth is > 0)
            {
                conditions.Add($"context.delegation_depth <= {cond.MaxDelegationDepth.Value}");
            }

            if (cond.AllowedOriginRoles is { Count: > 0 })
            {
                var roles = cond.AllowedOriginRoles
                    .Where(r => !string.IsNullOrWhiteSpace(r))
                    .Select(r => $"\"{EscapeCedar(r.Trim())}\"")
                    .Distinct(StringComparer.Ordinal)
                    .ToList();
                if (roles.Count == 1)
                    conditions.Add($"context.origin_role == {roles[0]}");
                else if (roles.Count > 1)
                    conditions.Add($"[{string.Join(", ", roles)}].contains(context.origin_role)");
            }

            if (cond.RequireHitlApproval)
            {
                conditions.Add("context.hitl_approved == true");
            }

            sb.AppendLine($"// Rule: {rule.Name}");
            sb.AppendLine($"@id(\"mesh-rule-{ruleId}\")");
            sb.AppendLine($"{effect} (");
            sb.AppendLine($"  {principalClause},");
            sb.AppendLine($"  {actionClause},");
            sb.AppendLine($"  resource is {ns}::AgentInterface");
            if (conditions.Count > 0)
            {
                sb.AppendLine(") when {");
                for (var i = 0; i < conditions.Count; i++)
                {
                    var suffix = i < conditions.Count - 1 ? " &&" : "";
                    sb.AppendLine($"  {conditions[i]}{suffix}");
                }
                sb.AppendLine("};");
            }
            else
            {
                sb.AppendLine(");");
            }
            sb.AppendLine();
        }

        return (sb.ToString().TrimEnd() + "\n", guardrailCount);
    }

    private static string EscapeCedar(string value) =>
        value.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static string SanitizePolicyId(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_')
                sb.Append(ch);
            else
                sb.Append('-');
        }
        return sb.Length > 0 ? sb.ToString() : "rule";
    }
}
