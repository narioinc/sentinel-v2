import React, { useEffect, useState } from "react";
import {
  Bot,
  ShieldCheck,
  ShieldAlert,
  Play,
  Code2,
  Plus,
  Trash2,
  Key,
  Download,
  PauseCircle,
  PlayCircle,
  Network,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Copy,
  RefreshCw,
} from "lucide-react";

export interface AgentInterface {
  name: string;
  protocol: string;
  hasExternalSideEffects: boolean;
  sensitivity: string;
  description?: string | null;
}

export interface AgentNode {
  agentId: string;
  displayName: string;
  description?: string | null;
  tier: string;
  protocol: string;
  trustLevel: string;
  status: string;
  identityMode: string;
  principalId: string;
  m2mKeyId?: string | null;
  m2mKeyPrefix?: string | null;
  interfaces: AgentInterface[];
}

export interface AgentMeshRuleConditions {
  sameTenantOnly: boolean;
  workflowScoped: boolean;
  maxDelegationDepth?: number | null;
  allowedOriginRoles?: string[] | null;
  requireHitlApproval: boolean;
}

export interface AgentMeshRule {
  ruleId: string;
  name: string;
  description?: string | null;
  effect: string;
  sourceType: string;
  sourceId: string;
  targetAgentId: string;
  targetInterfaces: string[];
  actions: string[];
  conditions: AgentMeshRuleConditions;
}

export interface AgentMeshGuardrails {
  maxGlobalDelegationDepth: number;
  blockSelfInvocationLoops: boolean;
  blockCrossTenantCalls: boolean;
  blockUntrustedSideEffects: boolean;
  requireSignedDelegationChain: boolean;
  defaultDenyUnregisteredAgents: boolean;
}

export interface AgentMeshState {
  appId: string;
  namespace: string;
  policyId: string;
  lastCompiledVersion?: number | null;
  activePolicyVersion: number;
  hasUnpublishedChanges: boolean;
  agents: AgentNode[];
  rules: AgentMeshRule[];
  guardrails: AgentMeshGuardrails;
  updatedAtUtc: string;
}

interface CompileResponse {
  schema: string;
  policies: string;
  activePolicies?: string | null;
  registeredAgents: number;
  activeRules: number;
  guardrailRules: number;
  warnings: string[];
}

interface SimulateResponse {
  decision: "ALLOW" | "DENY";
  callingAgentId: string;
  targetAgentId: string;
  action: string;
  resourceId: string;
  matchedPolicyIds: string[];
  diagnostics: string[];
  usedCompiledDraft: boolean;
}

interface Props {
  appId: string;
  apiFetch: <T = any>(path: string, init?: RequestInit) => Promise<T>;
}

const ALL_ACTIONS = [
  "order_work",
  "get_update",
  "check_completion",
  "cancel_work",
  "invoke_tool",
  "read_resource",
  "get_prompt",
  "list_capabilities",
];

const TIERS = ["orchestrator", "specialist", "worker", "external"];

export const AgentMeshTab: React.FC<Props> = ({ appId, apiFetch }) => {
  const [subTab, setSubTab] = useState<"topology" | "agents" | "rules" | "simulate" | "publish">("topology");
  const [mesh, setMesh] = useState<AgentMeshState | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Agent creation form state
  const [agentId, setAgentId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [tier, setTier] = useState("specialist");
  const [protocol, setProtocol] = useState("mcp");
  const [trustLevel, setTrustLevel] = useState("internal");
  const [identityMode, setIdentityMode] = useState("sentinel_m2m_key");
  const [principalId, setPrincipalId] = useState("");
  const [ifaceName, setIfaceName] = useState("");
  const [ifaceSideEffects, setIfaceSideEffects] = useState(false);

  // Issued key modal/banner + proxy YAML viewer
  const [issuedKey, setIssuedKey] = useState<{ agentId: string; keyPrefix: string; plainTextKey: string } | null>(null);
  const [proxyYaml, setProxyYaml] = useState<{ agentId: string; protocol: string; content: string } | null>(null);

  // Rule creation form state
  const [ruleName, setRuleName] = useState("");
  const [ruleEffect, setRuleEffect] = useState<"permit" | "forbid">("permit");
  const [ruleSourceType, setRuleSourceType] = useState<"agent" | "tier">("agent");
  const [ruleSourceId, setRuleSourceId] = useState("");
  const [ruleTargetAgent, setRuleTargetAgent] = useState("*");
  const [ruleTargetInterfaces, setRuleTargetInterfaces] = useState("*");
  const [ruleActions, setRuleActions] = useState<string[]>(["order_work", "get_update", "check_completion"]);
  const [ruleSameTenant, setRuleSameTenant] = useState(true);
  const [ruleWorkflowScoped, setRuleWorkflowScoped] = useState(false);
  const [ruleMaxDepth, setRuleMaxDepth] = useState<string>("");
  const [ruleOriginRoles, setRuleOriginRoles] = useState("");
  const [ruleHitl, setRuleHitl] = useState(false);

  // Simulator state
  const [simCaller, setSimCaller] = useState("");
  const [simTarget, setSimTarget] = useState("");
  const [simInterface, setSimInterface] = useState("");
  const [simAction, setSimAction] = useState("order_work");
  const [simTenant, setSimTenant] = useState("tenant_acme");
  const [simTargetTenant, setSimTargetTenant] = useState("tenant_acme");
  const [simWorkflow, setSimWorkflow] = useState("wf_100");
  const [simDepth, setSimDepth] = useState(1);
  const [simOriginRole, setSimOriginRole] = useState("developer");
  const [simHitl, setSimHitl] = useState(false);
  const [simSigned, setSimSigned] = useState(true);
  const [simResult, setSimResult] = useState<SimulateResponse | null>(null);

  // Compile & publish state
  const [compiled, setCompiled] = useState<CompileResponse | null>(null);
  const [changeNotes, setChangeNotes] = useState("");

  const loadMesh = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiFetch<AgentMeshState>(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh`);
      setMesh(data);
      if (data.agents.length > 0 && !simCaller) {
        setSimCaller(data.agents[0].agentId);
        setSimTarget(data.agents[Math.min(1, data.agents.length - 1)].agentId);
      }
    } catch (e: any) {
      setError(e?.message || "Failed to load Agent Mesh");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMesh();
  }, [appId]);

  const handleRegisterAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/agents`, {
        method: "POST",
        body: JSON.stringify({
          agentId: agentId.trim(),
          displayName: displayName.trim(),
          tier,
          protocol,
          trustLevel,
          identityMode,
          principalId: principalId.trim() || agentId.trim(),
          interfaces: ifaceName.trim()
            ? [
                {
                  name: ifaceName.trim(),
                  protocol,
                  hasExternalSideEffects: ifaceSideEffects,
                  sensitivity: ifaceSideEffects ? "high" : "low",
                },
              ]
            : [],
        }),
      });
      setAgentId("");
      setDisplayName("");
      setPrincipalId("");
      setIfaceName("");
      setIfaceSideEffects(false);
      setNotice("Agent registered in Sentinel Agent Mesh.");
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to register agent");
    }
  };

  const handleToggleStatus = async (agent: AgentNode) => {
    const nextStatus = agent.status === "suspended" ? "active" : "suspended";
    setError(null);
    try {
      await apiFetch(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/agents/${encodeURIComponent(agent.agentId)}/status`,
        {
          method: "PUT",
          body: JSON.stringify({ status: nextStatus }),
        }
      );
      setNotice(
        nextStatus === "suspended"
          ? `Agent '${agent.agentId}' quarantined (publish mesh to enforce live).`
          : `Agent '${agent.agentId}' reactivated.`
      );
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to update status");
    }
  };

  const handleDeleteAgent = async (id: string) => {
    setError(null);
    try {
      await apiFetch(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/agents/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to delete agent");
    }
  };

  const handleIssueKey = async (id: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ agentId: string; keyPrefix: string; plainTextKey: string }>(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/agents/${encodeURIComponent(id)}/issue-key`,
        { method: "POST", body: JSON.stringify({ lifetimeMinutes: 43200 }) }
      );
      setIssuedKey(res);
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to issue agent key");
    }
  };

  const handleFetchProxyConfig = async (id: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ agentId: string; protocol: string; content: string }>(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/agents/${encodeURIComponent(id)}/proxy-config`
      );
      setProxyYaml(res);
    } catch (err: any) {
      setError(err?.message || "Failed to generate proxy config");
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const interfaces = ruleTargetInterfaces
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const roles = ruleOriginRoles
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      await apiFetch(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/rules`, {
        method: "POST",
        body: JSON.stringify({
          name: ruleName.trim(),
          effect: ruleEffect,
          sourceType: ruleSourceType,
          sourceId: ruleSourceId.trim(),
          targetAgentId: ruleTargetAgent.trim() || "*",
          targetInterfaces: interfaces.length ? interfaces : ["*"],
          actions: ruleActions,
          conditions: {
            sameTenantOnly: ruleSameTenant,
            workflowScoped: ruleWorkflowScoped,
            maxDelegationDepth: ruleMaxDepth ? Number(ruleMaxDepth) : null,
            allowedOriginRoles: roles.length ? roles : null,
            requireHitlApproval: ruleHitl,
          },
        }),
      });
      setRuleName("");
      setNotice("Inter-agent authorization rule added.");
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to create rule");
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    setError(null);
    try {
      await apiFetch(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/rules/${encodeURIComponent(ruleId)}`, {
        method: "DELETE",
      });
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to delete rule");
    }
  };

  const handleUpdateGuardrails = async (next: AgentMeshGuardrails) => {
    setError(null);
    try {
      await apiFetch(`/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/guardrails`, {
        method: "PUT",
        body: JSON.stringify(next),
      });
      setNotice("Global Agent Mesh guardrails updated.");
      await loadMesh();
    } catch (err: any) {
      setError(err?.message || "Failed to update guardrails");
    }
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<SimulateResponse>(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/simulate`,
        {
          method: "POST",
          body: JSON.stringify({
            callingAgentId: simCaller,
            targetAgentId: simTarget,
            targetInterface: simInterface || null,
            action: simAction,
            tenantId: simTenant,
            targetTenantId: simTargetTenant,
            workflowId: simWorkflow,
            targetWorkflowId: simWorkflow,
            delegationDepth: Number(simDepth),
            originRole: simOriginRole,
            hitlApproved: simHitl,
            delegationSigned: simSigned,
            useDraftMesh: true,
          }),
        }
      );
      setSimResult(res);
    } catch (err: any) {
      setError(err?.message || "Simulation failed");
    }
  };

  const handleCompile = async () => {
    setError(null);
    try {
      const res = await apiFetch<CompileResponse>(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/compile`,
        { method: "POST" }
      );
      setCompiled(res);
    } catch (err: any) {
      setError(err?.message || "Compile failed");
    }
  };

  const handlePublish = async () => {
    setError(null);
    try {
      const res = await apiFetch<{ status: string; assignedVersion?: number; changeRequestId?: string }>(
        `/api/v1/apps/${encodeURIComponent(appId)}/agent-mesh/publish`,
        {
          method: "POST",
          body: JSON.stringify({ changeNotes: changeNotes.trim() || undefined }),
        }
      );
      setNotice(
        res.status === "PendingApproval"
          ? `Agent Mesh policy submitted for 4-Eyes Approval (Request ${res.changeRequestId}).`
          : `Agent Mesh policy compiled & published as Version v${res.assignedVersion}!`
      );
      setChangeNotes("");
      await loadMesh();
      await handleCompile();
    } catch (err: any) {
      setError(err?.message || "Publish failed");
    }
  };

  const toggleAction = (act: string) => {
    setRuleActions((prev) => (prev.includes(act) ? prev.filter((a) => a !== act) : [...prev, act]));
  };

  return (
    <div className="flex-1 p-5 space-y-5 overflow-y-auto bg-slate-50/60">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-teal-600 text-white flex items-center justify-center">
            <Network className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-bold text-slate-900">Sentinel Agent Mesh</h2>
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-teal-50 text-teal-700 border border-teal-200">
                A2A · MCP · Cedar Compiled
              </span>
              {mesh?.hasUnpublishedChanges && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-50 text-amber-700 border border-amber-200">
                  Unpublished Draft Changes
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500">
              Define zero-trust authorization boundaries between AI agents (Antigravity, Cline, Codex, OpenCode &amp; custom A2A/MCP services).
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={loadMesh}
            className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-white border border-slate-200 text-slate-600 hover:bg-slate-50 flex items-center gap-1"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={() => {
              setSubTab("publish");
              handleCompile();
            }}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-teal-600 text-white hover:bg-teal-700 flex items-center gap-1.5"
          >
            <Code2 className="w-3.5 h-3.5" /> Compile &amp; Publish Cedar
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-700 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> {notice}
        </div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        {(
          [
            ["topology", "Topology Graph", Network],
            ["agents", `Agents & Enrollment (${mesh?.agents.length ?? 0})`, Bot],
            ["rules", `Rules & Guardrails (${mesh?.rules.length ?? 0})`, ShieldCheck],
            ["simulate", "Call Simulator", Play],
            ["publish", "Cedar Preview & Publish", Code2],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            onClick={() => {
              setSubTab(key);
              if (key === "publish") handleCompile();
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition ${
              subTab === key
                ? "bg-slate-900 text-white"
                : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-100"
            }`}
          >
            <Icon className="w-3.5 h-3.5" /> {label}
          </button>
        ))}
      </div>

      {loading && !mesh && <div className="text-xs text-slate-500">Loading Agent Mesh...</div>}

      {/* 1. TOPOLOGY GRAPH */}
      {subTab === "topology" && mesh && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            {TIERS.map((tierName) => {
              const tierAgents = mesh.agents.filter((a) => a.tier === tierName);
              return (
                <div key={tierName} className="bg-white border border-slate-200 rounded-xl p-3 space-y-2.5">
                  <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                    <span className="text-xs font-bold uppercase tracking-wider text-slate-700">
                      {tierName}s
                    </span>
                    <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">
                      {tierAgents.length}
                    </span>
                  </div>
                  {tierAgents.length === 0 ? (
                    <div className="text-[11px] text-slate-400 italic py-4 text-center">No {tierName} agents</div>
                  ) : (
                    tierAgents.map((a) => (
                      <div
                        key={a.agentId}
                        className={`p-2.5 rounded-lg border text-xs space-y-1 ${
                          a.status === "suspended"
                            ? "bg-rose-50/60 border-rose-200"
                            : "bg-slate-50 border-slate-200"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-bold text-slate-900 truncate">{a.displayName}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                              a.status === "suspended"
                                ? "bg-rose-100 text-rose-700"
                                : "bg-emerald-100 text-emerald-700"
                            }`}
                          >
                            {a.status}
                          </span>
                        </div>
                        <div className="font-mono text-[10px] text-slate-500">{a.agentId}</div>
                        <div className="flex flex-wrap gap-1 pt-1">
                          <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-semibold uppercase">
                            {a.protocol}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 text-[10px]">
                            {a.trustLevel}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-teal-50 text-teal-700 text-[10px]">
                            {a.identityMode}
                          </span>
                        </div>
                        {a.interfaces.length > 0 && (
                          <div className="pt-1 text-[10px] text-slate-600">
                            Interfaces: {a.interfaces.map((i) => i.name).join(", ")}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              );
            })}
          </div>

          {/* Directed Authorization Edges */}
          <div className="bg-white border border-slate-200 rounded-xl p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 mb-3">
              Inter-Agent Call Boundaries ({mesh.rules.length} Rules)
            </h3>
            {mesh.rules.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center">
                No call edges configured yet. All agent-to-agent calls are denied by default.
              </div>
            ) : (
              <div className="space-y-2">
                {mesh.rules.map((r) => (
                  <div
                    key={r.ruleId}
                    className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg border border-slate-200 bg-slate-50/70 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded font-bold uppercase text-[10px] ${
                          r.effect === "forbid"
                            ? "bg-rose-100 text-rose-700"
                            : r.conditions.requireHitlApproval
                            ? "bg-amber-100 text-amber-800"
                            : "bg-emerald-100 text-emerald-700"
                        }`}
                      >
                        {r.effect === "forbid" ? "FORBID" : r.conditions.requireHitlApproval ? "PERMIT (HITL)" : "PERMIT"}
                      </span>
                      <span className="font-mono font-semibold text-slate-800">
                        {r.sourceType === "tier" ? `tier:${r.sourceId}` : r.sourceId}
                      </span>
                      <span className="text-slate-400">→</span>
                      <span className="font-mono font-semibold text-teal-800">
                        {r.targetAgentId}/{r.targetInterfaces.join(",")}
                      </span>
                      <span className="text-slate-500">[{r.actions.join(", ")}]</span>
                    </div>
                    <div className="flex items-center gap-1.5 text-[10px] text-slate-500">
                      {r.conditions.sameTenantOnly && <span className="px-1.5 py-0.5 bg-white border rounded">Same-Tenant</span>}
                      {r.conditions.workflowScoped && <span className="px-1.5 py-0.5 bg-white border rounded">Workflow-Scoped</span>}
                      {r.conditions.maxDelegationDepth && (
                        <span className="px-1.5 py-0.5 bg-white border rounded">Max Depth {r.conditions.maxDelegationDepth}</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 2. AGENTS & ENROLLMENT */}
      {subTab === "agents" && mesh && (
        <div className="space-y-4">
          {issuedKey && (
            <div className="p-4 rounded-xl bg-amber-50 border border-amber-300 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <strong className="text-amber-900">
                  Show-Once Agent M2M Key Issued for <code>{issuedKey.agentId}</code>
                </strong>
                <button onClick={() => setIssuedKey(null)} className="text-amber-800 underline">
                  Dismiss
                </button>
              </div>
              <div className="font-mono bg-white p-2 rounded border border-amber-200 break-all flex items-center justify-between gap-2">
                <span>{issuedKey.plainTextKey}</span>
                <button
                  onClick={() => navigator.clipboard?.writeText(issuedKey.plainTextKey)}
                  className="px-2 py-1 rounded bg-amber-100 text-amber-900 flex items-center gap-1 shrink-0"
                >
                  <Copy className="w-3 h-3" /> Copy
                </button>
              </div>
              <p className="text-[11px] text-amber-800">
                Pass this key in <code>X-Sentinel-Agent-Key</code> inside Antigravity, Cline, Codex, or OpenCode MCP config.
              </p>
            </div>
          )}

          {proxyYaml && (
            <div className="p-4 rounded-xl bg-slate-900 text-slate-100 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <strong>
                  Auto-Generated <code>sentinel-proxy.yaml</code> for {proxyYaml.agentId} ({proxyYaml.protocol.toUpperCase()})
                </strong>
                <button onClick={() => setProxyYaml(null)} className="text-slate-300 underline">
                  Close
                </button>
              </div>
              <pre className="text-[11px] overflow-x-auto p-3 rounded bg-slate-950 border border-slate-800">
                {proxyYaml.content}
              </pre>
            </div>
          )}

          <form onSubmit={handleRegisterAgent} className="bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 flex items-center gap-1.5">
              <Plus className="w-3.5 h-3.5" /> Register AI Agent
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <input
                required
                placeholder="Agent ID (e.g. billing-agent)"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="px-3 py-2 border border-slate-200 rounded-lg"
              />
              <input
                required
                placeholder="Display Name (e.g. Billing Specialist)"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="px-3 py-2 border border-slate-200 rounded-lg"
              />
              <input
                placeholder="Principal / SPIFFE ID (optional)"
                value={principalId}
                onChange={(e) => setPrincipalId(e.target.value)}
                className="px-3 py-2 border border-slate-200 rounded-lg"
              />
              <select value={tier} onChange={(e) => setTier(e.target.value)} className="px-3 py-2 border border-slate-200 rounded-lg">
                {TIERS.map((t) => (
                  <option key={t} value={t}>
                    Tier: {t}
                  </option>
                ))}
              </select>
              <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="px-3 py-2 border border-slate-200 rounded-lg">
                <option value="a2a">Protocol: A2A</option>
                <option value="mcp">Protocol: MCP</option>
                <option value="http">Protocol: HTTP</option>
                <option value="grpc">Protocol: gRPC</option>
              </select>
              <select value={identityMode} onChange={(e) => setIdentityMode(e.target.value)} className="px-3 py-2 border border-slate-200 rounded-lg">
                <option value="sentinel_m2m_key">Identity: Sentinel M2M Key</option>
                <option value="oidc_jwt">Identity: External IdP OAuth JWT</option>
                <option value="mtls_spiffe">Identity: mTLS / SPIFFE</option>
              </select>
              <select value={trustLevel} onChange={(e) => setTrustLevel(e.target.value)} className="px-3 py-2 border border-slate-200 rounded-lg">
                <option value="internal">Trust: internal</option>
                <option value="partner">Trust: partner</option>
                <option value="untrusted">Trust: untrusted</option>
              </select>
              <input
                placeholder="Exposed Interface / MCP Tool (e.g. issue_refund)"
                value={ifaceName}
                onChange={(e) => setIfaceName(e.target.value)}
                className="px-3 py-2 border border-slate-200 rounded-lg"
              />
              <label className="flex items-center gap-2 px-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={ifaceSideEffects}
                  onChange={(e) => setIfaceSideEffects(e.target.checked)}
                />
                Has External Side Effects
              </label>
            </div>
            <button type="submit" className="px-4 py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800">
              Register Agent
            </button>
          </form>

          <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
            {mesh.agents.map((a) => (
              <div key={a.agentId} className="p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-slate-900">{a.displayName}</span>
                    <code className="text-[11px] text-slate-500">{a.agentId}</code>
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-[10px] uppercase">{a.tier}</span>
                    <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] uppercase">{a.protocol}</span>
                    {a.m2mKeyPrefix && (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono text-[10px]">
                        Key: {a.m2mKeyPrefix}
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Principal: <code>{a.principalId}</code> · Identity: {a.identityMode} · Trust: {a.trustLevel}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => handleIssueKey(a.agentId)}
                    className="px-2.5 py-1.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 font-semibold flex items-center gap-1 hover:bg-amber-100"
                  >
                    <Key className="w-3.5 h-3.5" /> Issue Key
                  </button>
                  <button
                    onClick={() => handleFetchProxyConfig(a.agentId)}
                    className="px-2.5 py-1.5 rounded-lg bg-teal-50 border border-teal-200 text-teal-800 font-semibold flex items-center gap-1 hover:bg-teal-100"
                  >
                    <Download className="w-3.5 h-3.5" /> Proxy YAML
                  </button>
                  <button
                    onClick={() => handleToggleStatus(a)}
                    className={`px-2.5 py-1.5 rounded-lg border font-semibold flex items-center gap-1 ${
                      a.status === "suspended"
                        ? "bg-emerald-50 border-emerald-200 text-emerald-700"
                        : "bg-rose-50 border-rose-200 text-rose-700"
                    }`}
                  >
                    {a.status === "suspended" ? (
                      <>
                        <PlayCircle className="w-3.5 h-3.5" /> Reactivate
                      </>
                    ) : (
                      <>
                        <PauseCircle className="w-3.5 h-3.5" /> Quarantine
                      </>
                    )}
                  </button>
                  <button
                    onClick={() => handleDeleteAgent(a.agentId)}
                    aria-label={`Delete ${a.agentId}`}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 3. RULES & GUARDRAILS */}
      {subTab === "rules" && mesh && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-7 space-y-4">
            <form onSubmit={handleAddRule} className="bg-white border border-slate-200 rounded-xl p-4 space-y-3 text-xs">
              <h3 className="font-bold uppercase tracking-wider text-slate-700">Add Inter-Agent Rule</h3>
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  required
                  placeholder="Rule Name"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  className="col-span-2 px-3 py-2 border border-slate-200 rounded-lg"
                />
                <select value={ruleEffect} onChange={(e) => setRuleEffect(e.target.value as any)} className="px-3 py-2 border rounded-lg">
                  <option value="permit">Effect: PERMIT</option>
                  <option value="forbid">Effect: FORBID</option>
                </select>
                <select value={ruleSourceType} onChange={(e) => setRuleSourceType(e.target.value as any)} className="px-3 py-2 border rounded-lg">
                  <option value="agent">Source: Specific Agent</option>
                  <option value="tier">Source: Agent Tier</option>
                </select>
                <input
                  required
                  placeholder={ruleSourceType === "tier" ? "Tier (orchestrator/specialist...)" : "Source Agent ID"}
                  value={ruleSourceId}
                  onChange={(e) => setRuleSourceId(e.target.value)}
                  className="px-3 py-2 border rounded-lg"
                />
                <input
                  placeholder="Target Agent ID (or *)"
                  value={ruleTargetAgent}
                  onChange={(e) => setRuleTargetAgent(e.target.value)}
                  className="px-3 py-2 border rounded-lg"
                />
                <input
                  placeholder="Target Interfaces (comma-separated or *)"
                  value={ruleTargetInterfaces}
                  onChange={(e) => setRuleTargetInterfaces(e.target.value)}
                  className="px-3 py-2 border rounded-lg"
                />
                <input
                  placeholder="Max Depth Override (optional)"
                  type="number"
                  value={ruleMaxDepth}
                  onChange={(e) => setRuleMaxDepth(e.target.value)}
                  className="px-3 py-2 border rounded-lg"
                />
                <input
                  placeholder="Allowed Origin Roles (comma-separated)"
                  value={ruleOriginRoles}
                  onChange={(e) => setRuleOriginRoles(e.target.value)}
                  className="col-span-2 px-3 py-2 border rounded-lg"
                />
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ALL_ACTIONS.map((act) => (
                  <button
                    type="button"
                    key={act}
                    onClick={() => toggleAction(act)}
                    className={`px-2 py-1 rounded border text-[11px] font-mono ${
                      ruleActions.includes(act)
                        ? "bg-teal-600 text-white border-teal-600"
                        : "bg-slate-50 text-slate-600 border-slate-200"
                    }`}
                  >
                    {act}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap gap-4 pt-1 text-slate-700">
                <label className="flex items-center gap-1.5">
                  <input type="checkbox" checked={ruleSameTenant} onChange={(e) => setRuleSameTenant(e.target.checked)} />
                  Same Tenant Only
                </label>
                <label className="flex items-center gap-1.5">
                  <input type="checkbox" checked={ruleWorkflowScoped} onChange={(e) => setRuleWorkflowScoped(e.target.checked)} />
                  Workflow Scoped
                </label>
                <label className="flex items-center gap-1.5">
                  <input type="checkbox" checked={ruleHitl} onChange={(e) => setRuleHitl(e.target.checked)} />
                  Require HITL Approval
                </label>
              </div>
              <button type="submit" className="px-4 py-2 rounded-lg bg-slate-900 text-white font-semibold">
                Save Rule
              </button>
            </form>

            <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
              {mesh.rules.map((r) => (
                <div key={r.ruleId} className="p-3 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-bold text-slate-900">{r.name}</div>
                    <div className="text-[11px] text-slate-500 font-mono">
                      {r.effect.toUpperCase()} {r.sourceType}:{r.sourceId} → {r.targetAgentId} ({r.actions.join(", ")})
                    </div>
                  </div>
                  <button
                    onClick={() => handleDeleteRule(r.ruleId)}
                    aria-label={`Delete rule ${r.name}`}
                    className="p-1.5 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Global Guardrails */}
          <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-4 space-y-3 h-fit text-xs">
            <h3 className="font-bold uppercase tracking-wider text-slate-700 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-rose-600" /> Global Deterministic Guardrails
            </h3>
            <p className="text-[11px] text-slate-500">
              Compiled into hard Cedar <code>forbid</code> policies that cannot be bypassed by prompt injection.
            </p>
            <div className="space-y-2.5">
              <label className="flex items-center justify-between gap-2">
                <span>Max Global Delegation Depth</span>
                <input
                  type="number"
                  min={0}
                  max={20}
                  value={mesh.guardrails.maxGlobalDelegationDepth}
                  onChange={(e) =>
                    handleUpdateGuardrails({
                      ...mesh.guardrails,
                      maxGlobalDelegationDepth: Number(e.target.value),
                    })
                  }
                  className="w-16 px-2 py-1 border rounded text-center font-mono"
                />
              </label>
              {(
                [
                  ["blockSelfInvocationLoops", "Block Self-Invocation & Chain Loops"],
                  ["blockCrossTenantCalls", "Enforce Cross-Tenant Agent Isolation"],
                  ["blockUntrustedSideEffects", "Block Untrusted Agents from Side Effects"],
                  ["requireSignedDelegationChain", "Require Signed X-Sentinel-Delegation"],
                  ["defaultDenyUnregisteredAgents", "Default-Deny Unregistered Agents"],
                ] as const
              ).map(([field, label]) => (
                <label key={field} className="flex items-center justify-between gap-2 py-1 border-t border-slate-100">
                  <span>{label}</span>
                  <input
                    type="checkbox"
                    checked={mesh.guardrails[field]}
                    onChange={(e) =>
                      handleUpdateGuardrails({
                        ...mesh.guardrails,
                        [field]: e.target.checked,
                      })
                    }
                  />
                </label>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 4. CALL SIMULATOR */}
      {subTab === "simulate" && mesh && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
          <form onSubmit={handleSimulate} className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="font-bold uppercase tracking-wider text-slate-700">Simulate Inter-Agent Call</h3>
            <div className="grid grid-cols-2 gap-2.5">
              <input
                required
                placeholder="Calling Agent ID"
                value={simCaller}
                onChange={(e) => setSimCaller(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                required
                placeholder="Target Agent ID"
                value={simTarget}
                onChange={(e) => setSimTarget(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                placeholder="Target Interface / Tool"
                value={simInterface}
                onChange={(e) => setSimInterface(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <select value={simAction} onChange={(e) => setSimAction(e.target.value)} className="px-3 py-2 border rounded-lg">
                {ALL_ACTIONS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <input
                placeholder="Caller Tenant"
                value={simTenant}
                onChange={(e) => setSimTenant(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                placeholder="Target Tenant"
                value={simTargetTenant}
                onChange={(e) => setSimTargetTenant(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                placeholder="Workflow ID"
                value={simWorkflow}
                onChange={(e) => setSimWorkflow(e.target.value)}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                type="number"
                min={0}
                placeholder="Delegation Depth"
                value={simDepth}
                onChange={(e) => setSimDepth(Number(e.target.value))}
                className="px-3 py-2 border rounded-lg"
              />
              <input
                placeholder="Origin Role"
                value={simOriginRole}
                onChange={(e) => setSimOriginRole(e.target.value)}
                className="col-span-2 px-3 py-2 border rounded-lg"
              />
            </div>
            <div className="flex gap-4">
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={simHitl} onChange={(e) => setSimHitl(e.target.checked)} />
                HITL Approved
              </label>
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={simSigned} onChange={(e) => setSimSigned(e.target.checked)} />
                Signed Delegation Header
              </label>
            </div>
            <button type="submit" className="px-4 py-2 rounded-lg bg-teal-600 text-white font-semibold hover:bg-teal-700">
              Run Cedar Explain Simulation
            </button>
          </form>

          <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="font-bold uppercase tracking-wider text-slate-700">Simulation Decision</h3>
            {!simResult ? (
              <div className="text-slate-400 py-8 text-center">Run a simulation to inspect the exact Cedar decision trace.</div>
            ) : (
              <div className="space-y-3">
                <div
                  className={`p-3 rounded-lg border flex items-center gap-2 font-bold text-sm ${
                    simResult.decision === "ALLOW"
                      ? "bg-emerald-50 border-emerald-200 text-emerald-800"
                      : "bg-rose-50 border-rose-200 text-rose-800"
                  }`}
                >
                  {simResult.decision === "ALLOW" ? (
                    <CheckCircle2 className="w-5 h-5" />
                  ) : (
                    <XCircle className="w-5 h-5" />
                  )}
                  {simResult.decision} — {simResult.callingAgentId} → {simResult.resourceId} ({simResult.action})
                </div>
                <div>
                  <div className="font-semibold text-slate-700 mb-1">Matched Policy IDs</div>
                  <div className="flex flex-wrap gap-1.5">
                    {simResult.matchedPolicyIds.length === 0 ? (
                      <span className="text-slate-400">Default Deny (no matching permit policy)</span>
                    ) : (
                      simResult.matchedPolicyIds.map((pid) => (
                        <span key={pid} className="px-2 py-0.5 rounded bg-slate-100 font-mono text-[11px]">
                          {pid}
                        </span>
                      ))
                    )}
                  </div>
                </div>
                {simResult.diagnostics.length > 0 && (
                  <div>
                    <div className="font-semibold text-slate-700 mb-1">Diagnostics</div>
                    <ul className="list-disc pl-4 space-y-1 text-slate-600">
                      {simResult.diagnostics.map((d, idx) => (
                        <li key={idx}>{d}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 5. CEDAR PREVIEW & PUBLISH */}
      {subTab === "publish" && (
        <div className="space-y-4 text-xs">
          <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <input
              placeholder="Publish change notes (e.g. Added billing-agent HITL guardrail)"
              value={changeNotes}
              onChange={(e) => setChangeNotes(e.target.value)}
              className="flex-1 min-w-[240px] px-3 py-2 border border-slate-200 rounded-lg"
            />
            <div className="flex items-center gap-2">
              <button onClick={handleCompile} className="px-3 py-2 rounded-lg border border-slate-200 font-semibold">
                Re-Compile Preview
              </button>
              <button onClick={handlePublish} className="px-4 py-2 rounded-lg bg-teal-600 text-white font-semibold hover:bg-teal-700">
                Publish to Sentinel Policy Store
              </button>
            </div>
          </div>

          {compiled && (
            <>
              {compiled.warnings.length > 0 && (
                <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 space-y-1">
                  <div className="font-bold">Compiler Warnings</div>
                  {compiled.warnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              )}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-slate-900 text-slate-100 rounded-xl p-4">
                  <div className="font-bold mb-2 text-teal-300">Compiled Cedar Schema</div>
                  <pre className="text-[11px] overflow-x-auto">{compiled.schema}</pre>
                </div>
                <div className="bg-slate-900 text-slate-100 rounded-xl p-4">
                  <div className="font-bold mb-2 text-emerald-300">
                    Compiled Cedar Policies ({compiled.guardrailRules} Guardrails + {compiled.activeRules} Rules)
                  </div>
                  <pre className="text-[11px] overflow-x-auto max-h-[420px]">{compiled.policies}</pre>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
};
