import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { AgentMeshTab, type AgentMeshState } from "./AgentMeshTab";

const sampleMesh: AgentMeshState = {
  appId: "app_ai_mesh",
  namespace: "AiAgentMesh",
  policyId: "default",
  lastCompiledVersion: 1,
  activePolicyVersion: 1,
  hasUnpublishedChanges: false,
  agents: [
    {
      agentId: "support-orchestrator",
      displayName: "Support Orchestrator",
      tier: "orchestrator",
      protocol: "a2a",
      trustLevel: "internal",
      status: "active",
      identityMode: "sentinel_m2m_key",
      principalId: "support-orchestrator",
      interfaces: [{ name: "tasks_send", protocol: "a2a", hasExternalSideEffects: false, sensitivity: "low" }],
    },
    {
      agentId: "billing-agent",
      displayName: "Billing MCP Agent",
      tier: "specialist",
      protocol: "mcp",
      trustLevel: "internal",
      status: "active",
      identityMode: "oidc_jwt",
      principalId: "billing-agent",
      interfaces: [{ name: "issue_refund", protocol: "mcp", hasExternalSideEffects: true, sensitivity: "critical" }],
    },
  ],
  rules: [
    {
      ruleId: "r-1",
      name: "Orchestrator refund with HITL",
      effect: "permit",
      sourceType: "agent",
      sourceId: "support-orchestrator",
      targetAgentId: "billing-agent",
      targetInterfaces: ["issue_refund"],
      actions: ["invoke_tool"],
      conditions: {
        sameTenantOnly: true,
        workflowScoped: false,
        requireHitlApproval: true,
      },
    },
  ],
  guardrails: {
    maxGlobalDelegationDepth: 3,
    blockSelfInvocationLoops: true,
    blockCrossTenantCalls: true,
    blockUntrustedSideEffects: true,
    requireSignedDelegationChain: true,
    defaultDenyUnregisteredAgents: true,
  },
  updatedAtUtc: "2026-12-14T12:00:00Z",
};

describe("AgentMeshTab", () => {
  it("renders topology graph with tiered agents and HITL-gated call edge", async () => {
    const apiFetch = vi.fn().mockResolvedValue(sampleMesh);
    render(<AgentMeshTab appId="app_ai_mesh" apiFetch={apiFetch as any} />);

    await waitFor(() => expect(screen.getByText("Support Orchestrator")).toBeInTheDocument());
    expect(screen.getByText("Billing MCP Agent")).toBeInTheDocument();
    expect(screen.getByText("PERMIT (HITL)")).toBeInTheDocument();
  });

  it("issues an agent M2M key and previews auto-generated sentinel-proxy YAML", async () => {
    const apiFetch = vi.fn(async (path: string) => {
      if (path.endsWith("/issue-key")) {
        return {
          agentId: "support-orchestrator",
          keyPrefix: "snt_live_k123...",
          plainTextKey: "snt_live_demo_secret_token",
        };
      }
      if (path.endsWith("/proxy-config")) {
        return {
          agentId: "billing-agent",
          protocol: "mcp",
          content: "protocol: mcp\nagent_id: billing-agent",
        };
      }
      return sampleMesh;
    });

    render(<AgentMeshTab appId="app_ai_mesh" apiFetch={apiFetch as any} />);
    await waitFor(() => expect(screen.getByText("Support Orchestrator")).toBeInTheDocument());

    fireEvent.click(screen.getByText(/Agents & Enrollment/i));
    await waitFor(() => expect(screen.getAllByText("Issue Key").length).toBe(2));

    fireEvent.click(screen.getAllByText("Issue Key")[0]);
    await waitFor(() => expect(screen.getByText("snt_live_demo_secret_token")).toBeInTheDocument());

    fireEvent.click(screen.getAllByText("Proxy YAML")[1]);
    await waitFor(() => expect(screen.getByText(/protocol: mcp/i)).toBeInTheDocument());
  });

  it("runs Call Simulator and displays Cedar ALLOW/DENY decision", async () => {
    const apiFetch = vi.fn(async (path: string) => {
      if (path.endsWith("/simulate")) {
        return {
          decision: "DENY",
          callingAgentId: "support-orchestrator",
          targetAgentId: "billing-agent",
          action: "invoke_tool",
          resourceId: "billing-agent/issue_refund",
          matchedPolicyIds: ["mesh-guardrail-max-delegation-depth"],
          diagnostics: ["Delegation depth 4 exceeds max 3"],
          usedCompiledDraft: true,
        };
      }
      return sampleMesh;
    });

    render(<AgentMeshTab appId="app_ai_mesh" apiFetch={apiFetch as any} />);
    await waitFor(() => expect(screen.getByText("Support Orchestrator")).toBeInTheDocument());

    fireEvent.click(screen.getByText("Call Simulator"));
    fireEvent.click(screen.getByText("Run Cedar Explain Simulation"));

    await waitFor(() => expect(screen.getByText(/DENY — support-orchestrator/i)).toBeInTheDocument());
    expect(screen.getByText("mesh-guardrail-max-delegation-depth")).toBeInTheDocument();
  });

  it("compiles and publishes Cedar schema and policies", async () => {
    const apiFetch = vi.fn(async (path: string) => {
      if (path.endsWith("/compile")) {
        return {
          schema: "namespace AiAgentMesh { entity Agent; }",
          policies: '@id("mesh-guardrail-no-self-loops") forbid (principal, action, resource);',
          registeredAgents: 2,
          activeRules: 1,
          guardrailRules: 6,
          warnings: [],
        };
      }
      if (path.endsWith("/publish")) {
        return { status: "Published", assignedVersion: 2 };
      }
      return sampleMesh;
    });

    render(<AgentMeshTab appId="app_ai_mesh" apiFetch={apiFetch as any} />);
    await waitFor(() => expect(screen.getByText("Support Orchestrator")).toBeInTheDocument());

    fireEvent.click(screen.getByText("Cedar Preview & Publish"));
    await waitFor(() => expect(screen.getByText(/namespace AiAgentMesh/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText("Publish to Sentinel Policy Store"));
    await waitFor(() =>
      expect(screen.getByText(/compiled & published as Version v2/i)).toBeInTheDocument()
    );
  });
});
