using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Platform.Authz.Contracts.Dtos;
using Xunit;

namespace Platform.Authz.IntegrationTests;

public sealed class AgentMeshIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private const string AdminKey = "test-agent-mesh-admin-key";
    private readonly WebApplicationFactory<Program> _factory;

    public AgentMeshIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["SeedDemoData"] = "true",
                    ["Auth:PlatformAdminKey"] = AdminKey,
                    ["Auth:EnableDevHeaders"] = "true"
                });
            });
        });
    }

    private HttpClient CreateAdminClient()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", AdminKey);
        return client;
    }

    [Fact]
    public async Task Full_Agent_Mesh_Lifecycle_Guardrails_Simulation_KeyIssuance_And_ProxyExport_Work_EndToEnd()
    {
        using var admin = CreateAdminClient();
        var appId = $"app_mesh_{Guid.NewGuid():N}"[..18];

        // 1. Register a fresh application for the Agent Mesh
        var regResp = await admin.PostAsJsonAsync("/api/v1/admin/apps", new RegisterAppRequest(
            AppId: appId,
            Namespace: "SupportAgentMesh",
            DisplayName: "AI Support Agent Mesh",
            Description: "Multi-agent support automation mesh"));
        Assert.Equal(HttpStatusCode.Created, regResp.StatusCode);

        // 2. Register 4 agents across tiers & protocols (A2A, MCP, External Untrusted)
        var agents = new[]
        {
            new UpsertAgentNodeRequest(
                AgentId: "support-orchestrator",
                DisplayName: "Support Orchestrator",
                Tier: "orchestrator",
                Protocol: "a2a",
                TrustLevel: "internal",
                IdentityMode: "sentinel_m2m_key",
                Interfaces: [new AgentInterfaceDto("tasks_send", "a2a", false, "low")]),
            new UpsertAgentNodeRequest(
                AgentId: "research-agent",
                DisplayName: "Knowledge & CRM Research Agent",
                Tier: "specialist",
                Protocol: "a2a",
                TrustLevel: "internal",
                IdentityMode: "oidc_jwt",
                PrincipalId: "spiffe://prod/ns/agents/sa/research-agent",
                Interfaces:
                [
                    new AgentInterfaceDto("tasks_send", "a2a", false, "low"),
                    new AgentInterfaceDto("tasks_get", "a2a", false, "low")
                ]),
            new UpsertAgentNodeRequest(
                AgentId: "billing-agent",
                DisplayName: "Billing MCP Agent",
                Tier: "specialist",
                Protocol: "mcp",
                TrustLevel: "internal",
                IdentityMode: "mtls_spiffe",
                PrincipalId: "spiffe://prod/ns/agents/sa/billing-agent",
                Interfaces:
                [
                    new AgentInterfaceDto("get_invoice", "mcp", false, "medium"),
                    new AgentInterfaceDto("issue_refund", "mcp", true, "critical")
                ]),
            new UpsertAgentNodeRequest(
                AgentId: "external-webhook-bot",
                DisplayName: "External Partner Bot",
                Tier: "external",
                Protocol: "http",
                TrustLevel: "untrusted",
                IdentityMode: "sentinel_m2m_key",
                Interfaces: [new AgentInterfaceDto("notify", "http", true, "high")])
        };

        foreach (var a in agents)
        {
            var r = await admin.PostAsJsonAsync($"/api/v1/apps/{appId}/agent-mesh/agents", a);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        }

        // 3. Add fine-grained authorization rules
        var rules = new[]
        {
            new UpsertAgentMeshRuleRequest(
                RuleId: "r-orch-to-research",
                Name: "Orchestrators can dispatch & poll research-agent",
                Effect: "permit",
                SourceType: "tier",
                SourceId: "orchestrator",
                TargetAgentId: "research-agent",
                TargetInterfaces: ["tasks_send", "tasks_get"],
                Actions: ["order_work", "get_update", "check_completion"],
                Conditions: new AgentMeshRuleConditionsDto(
                    SameTenantOnly: true,
                    WorkflowScoped: true,
                    MaxDelegationDepth: 2)),
            new UpsertAgentMeshRuleRequest(
                RuleId: "r-orch-to-billing-refund",
                Name: "Orchestrator refund requires HITL & admin origin",
                Effect: "permit",
                SourceType: "agent",
                SourceId: "support-orchestrator",
                TargetAgentId: "billing-agent",
                TargetInterfaces: ["issue_refund"],
                Actions: ["invoke_tool"],
                Conditions: new AgentMeshRuleConditionsDto(
                    SameTenantOnly: true,
                    WorkflowScoped: false,
                    MaxDelegationDepth: 2,
                    AllowedOriginRoles: ["admin", "finance_lead"],
                    RequireHitlApproval: true)),
            new UpsertAgentMeshRuleRequest(
                RuleId: "r-ext-to-billing",
                Name: "External bot rule (still blocked by untrusted side-effects guardrail!)",
                Effect: "permit",
                SourceType: "agent",
                SourceId: "external-webhook-bot",
                TargetAgentId: "billing-agent",
                TargetInterfaces: ["issue_refund"],
                Actions: ["invoke_tool"],
                Conditions: new AgentMeshRuleConditionsDto(SameTenantOnly: true))
        };

        foreach (var rule in rules)
        {
            var r = await admin.PostAsJsonAsync($"/api/v1/apps/{appId}/agent-mesh/rules", rule);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        }

        // 4. Dry-run Compile & verify zero warnings
        var compileResp = await admin.PostAsync($"/api/v1/apps/{appId}/agent-mesh/compile", null);
        Assert.Equal(HttpStatusCode.OK, compileResp.StatusCode);
        var compiled = await compileResp.Content.ReadFromJsonAsync<CompileAgentMeshResponse>();
        Assert.NotNull(compiled);
        Assert.Equal(4, compiled.RegisteredAgents);
        Assert.Equal(3, compiled.ActiveRules);
        Assert.Empty(compiled.Warnings);

        // 5. Publish compiled mesh to Sentinel Policy Store
        var pubResp = await admin.PostAsJsonAsync($"/api/v1/apps/{appId}/agent-mesh/publish",
            new PublishAgentMeshRequest("Initial AI Support Agent Mesh v1"));
        Assert.Equal(HttpStatusCode.OK, pubResp.StatusCode);
        var published = await pubResp.Content.ReadFromJsonAsync<PublishAgentMeshResponse>();
        Assert.NotNull(published);
        Assert.Equal("Published", published.Status);
        Assert.Equal(1, published.AssignedVersion);

        // 6. Live Simulations via Explain engine
        // 6a. ALLOWED: orchestrator -> research-agent/tasks_send (same tenant, same workflow, depth 1, signed)
        var simAllow = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            TargetTenantId: "tenant_acme",
            WorkflowId: "wf_100",
            TargetWorkflowId: "wf_100",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("ALLOW", simAllow.Decision);

        // 6b. DENIED: Cross-tenant call blocked by guardrail
        var simCrossTenant = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            TargetTenantId: "tenant_globex",
            WorkflowId: "wf_100",
            TargetWorkflowId: "wf_100",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("DENY", simCrossTenant.Decision);
        Assert.Contains("mesh-guardrail-cross-tenant-isolation", simCrossTenant.MatchedPolicyIds);

        // 6c. DENIED: Excessive delegation depth (> 3)
        var simDepth = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            WorkflowId: "wf_100",
            DelegationDepth: 4,
            DelegationSigned: true));
        Assert.Equal("DENY", simDepth.Decision);
        Assert.Contains("mesh-guardrail-max-delegation-depth", simDepth.MatchedPolicyIds);

        // 6d. DENIED: Self-invocation loop
        var simSelfLoop = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "support-orchestrator",
            TargetInterface: "tasks_send",
            Action: "order_work",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("DENY", simSelfLoop.Decision);
        Assert.Contains("mesh-guardrail-no-self-loops", simSelfLoop.MatchedPolicyIds);

        // 6e. DENIED: Multi-hop cycle detected in agentChain
        var simCycle = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            WorkflowId: "wf_100",
            DelegationDepth: 2,
            DelegationSigned: true,
            AgentChain: ["research-agent", "support-orchestrator"]));
        Assert.Equal("DENY", simCycle.Decision);
        Assert.Contains("mesh-guardrail-chain-cycle-detected", simCycle.MatchedPolicyIds);

        // 6f. DENIED: Unsigned multi-hop delegation
        var simUnsigned = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            WorkflowId: "wf_100",
            DelegationDepth: 1,
            DelegationSigned: false));
        Assert.Equal("DENY", simUnsigned.Decision);
        Assert.Contains("mesh-guardrail-signed-delegation", simUnsigned.MatchedPolicyIds);

        // 6g. HITL Gate: billing refund DENIED without HITL, ALLOWED with HITL + admin origin
        var simRefundNoHitl = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "billing-agent",
            TargetInterface: "issue_refund",
            Action: "invoke_tool",
            OriginRole: "admin",
            HitlApproved: false));
        Assert.Equal("DENY", simRefundNoHitl.Decision);

        var simRefundHitl = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "billing-agent",
            TargetInterface: "issue_refund",
            Action: "invoke_tool",
            OriginRole: "admin",
            HitlApproved: true));
        Assert.Equal("ALLOW", simRefundHitl.Decision);

        // 6h. DENIED: Untrusted external bot blocked from side-effect tool even though permit rule exists
        var simUntrusted = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "external-webhook-bot",
            TargetAgentId: "billing-agent",
            TargetInterface: "issue_refund",
            Action: "invoke_tool",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("DENY", simUntrusted.Decision);
        Assert.Contains("mesh-guardrail-untrusted-side-effects", simUntrusted.MatchedPolicyIds);

        // 7. Quarantine / Suspend agent -> immediately blocks calls, then reactivate -> restores access
        var suspendResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/{appId}/agent-mesh/agents/research-agent/status",
            new UpdateAgentStatusRequest("suspended"));
        Assert.Equal(HttpStatusCode.OK, suspendResp.StatusCode);

        var simQuarantined = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            WorkflowId: "wf_100",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("DENY", simQuarantined.Decision);
        Assert.Contains("mesh-guardrail-suspended-target", simQuarantined.MatchedPolicyIds);

        var reactivateResp = await admin.PutAsJsonAsync(
            $"/api/v1/apps/{appId}/agent-mesh/agents/research-agent/status",
            new UpdateAgentStatusRequest("active"));
        Assert.Equal(HttpStatusCode.OK, reactivateResp.StatusCode);

        var simRestored = await SimulateAsync(admin, appId, new SimulateAgentCallRequest(
            CallingAgentId: "support-orchestrator",
            TargetAgentId: "research-agent",
            TargetInterface: "tasks_send",
            Action: "order_work",
            TenantId: "tenant_acme",
            WorkflowId: "wf_100",
            DelegationDepth: 1,
            DelegationSigned: true));
        Assert.Equal("ALLOW", simRestored.Decision);

        // 8. 1-Click Agent M2M Key Issuance
        var keyResp = await admin.PostAsJsonAsync(
            $"/api/v1/apps/{appId}/agent-mesh/agents/support-orchestrator/issue-key",
            new IssueAgentKeyRequest("Orchestrator Runtime Key", 1440));
        Assert.Equal(HttpStatusCode.OK, keyResp.StatusCode);
        var issuedKey = await keyResp.Content.ReadFromJsonAsync<IssueAgentKeyResponse>();
        Assert.NotNull(issuedKey);
        Assert.StartsWith("snt_live_", issuedKey.PlainTextKey);

        var meshState = await admin.GetFromJsonAsync<AgentMeshStateDto>($"/api/v1/apps/{appId}/agent-mesh");
        Assert.NotNull(meshState);
        var orchNode = meshState.Agents.Single(a => a.AgentId == "support-orchestrator");
        Assert.Equal(issuedKey.KeyId, orchNode.M2mKeyId);

        // 9. Export sentinel-proxy YAML for MCP & A2A agents
        var mcpProxy = await admin.GetFromJsonAsync<AgentProxyConfigResponse>(
            $"/api/v1/apps/{appId}/agent-mesh/agents/billing-agent/proxy-config");
        Assert.NotNull(mcpProxy);
        Assert.Equal("mcp", mcpProxy.Protocol);
        Assert.Contains("protocol: mcp", mcpProxy.Content);
        Assert.Contains("auto_chain_for_unmodified_agents: true", mcpProxy.Content);

        var a2aProxy = await admin.GetFromJsonAsync<AgentProxyConfigResponse>(
            $"/api/v1/apps/{appId}/agent-mesh/agents/research-agent/proxy-config");
        Assert.NotNull(a2aProxy);
        Assert.Equal("a2a", a2aProxy.Protocol);
        Assert.Contains("protocol: a2a", a2aProxy.Content);
    }

    [Fact]
    public async Task Agent_Mesh_Validation_Rejects_Invalid_Inputs_And_Unauthenticated_Requests()
    {
        using var anon = _factory.CreateClient();
        var unauth = await anon.GetAsync("/api/v1/apps/app_brand_dam/agent-mesh");
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

        using var admin = CreateAdminClient();
        var badAgent = await admin.PostAsJsonAsync("/api/v1/apps/app_brand_dam/agent-mesh/agents",
            new UpsertAgentNodeRequest("bad-agent", "Bad", Tier: "invalid_tier"));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, badAgent.StatusCode);

        var badRule = await admin.PostAsJsonAsync("/api/v1/apps/app_brand_dam/agent-mesh/rules",
            new UpsertAgentMeshRuleRequest(null, "Bad Action", SourceId: "a1", Actions: ["drop_database"]));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, badRule.StatusCode);

        var badGuardrails = await admin.PutAsJsonAsync("/api/v1/apps/app_brand_dam/agent-mesh/guardrails",
            new AgentMeshGuardrailsDto(MaxGlobalDelegationDepth: 99));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, badGuardrails.StatusCode);
    }

    private static async Task<SimulateAgentCallResponse> SimulateAsync(
        HttpClient client,
        string appId,
        SimulateAgentCallRequest req)
    {
        var resp = await client.PostAsJsonAsync($"/api/v1/apps/{appId}/agent-mesh/simulate", req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var result = await resp.Content.ReadFromJsonAsync<SimulateAgentCallResponse>();
        Assert.NotNull(result);
        return result;
    }
}
