import React, { useMemo, useRef, useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { DiffEditor, Editor } from "@monaco-editor/react";
import {
  ShieldCheck,
  History,
  RotateCcw,
  Plus,
  Clock,
  KeyRound,
  AlertTriangle,
  Layers,
  Lock,
  ClipboardList,
  Building2,
  Key,
  Users,
  LogOut,
  Shield,
  Code2,
  Eye
} from "lucide-react";
import { SchemaGraphView } from "./components/SchemaGraphView";
import { PolicyVisualView } from "./components/PolicyVisualView";
import { PolicyVisualDiffView } from "./components/PolicyVisualDiffView";
import { EnterpriseSuiteTab } from "./components/EnterpriseSuiteTab";
import { AgentMeshTab } from "./components/AgentMeshTab";
import { parseCedarPolicies, parseCedarSchema } from "./utils/cedarVisualParser";
import { OrgAuditTrailView } from "./components/OrgAuditTrailView";
import { TenantsAndPoliciesTab } from "./components/TenantsAndPoliciesTab";
import { AppApiKeysTab } from "./components/AppApiKeysTab";
import { FourEyesGovernanceBar } from "./components/FourEyesGovernanceBar";
import { AuthGate } from "./components/AuthGate";
import { UserSecurityModal } from "./components/UserSecurityModal";
import { OrganizationView } from "./components/OrganizationView";
import {
  registerCedarLanguage,
  AppSummaryDto,
  AppPolicySummaryDto,
  AuthBootstrapStatusDto,
  AuthenticatedUserDto,
  PolicyVersionSummaryDto,
  PolicyVersionDetailDto,
  ActivationHistoryDto,
  RoleGrantDto,
  SystemCapabilitiesDto
} from "./cedar";

const API_BASE = (import.meta as any).env?.VITE_API_BASE || "";

function buildAuthHeaders(extra?: HeadersInit): HeadersInit {
  const headers: Record<string, string> = {
    "Content-Type": "application/json"
  };
  const bearer = sessionStorage.getItem("sentinel_bearer_token");
  if (bearer) headers["Authorization"] = `Bearer ${bearer}`;
  const adminKey = sessionStorage.getItem("sentinel_admin_key");
  if (adminKey) headers["X-Platform-Admin-Key"] = adminKey;
  return { ...headers, ...(extra as Record<string, string> | undefined) };
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: buildAuthHeaders(init?.headers)
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || err.title || "API request failed");
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

export const App: React.FC = () => {
  const queryClient = useQueryClient();
  const [section, setSection] = useState<"apps" | "audit" | "org">("apps");
  const [securityModalOpen, setSecurityModalOpen] = useState(false);

  const { data: bootstrapStatus, isLoading: loadingBootstrap, refetch: refetchBootstrap } = useQuery<AuthBootstrapStatusDto>({
    queryKey: ["auth-bootstrap-status"],
    queryFn: () => apiFetch("/api/v1/auth/bootstrap-status")
  });

  const { data: capabilities } = useQuery<SystemCapabilitiesDto>({
    queryKey: ["system-capabilities"],
    retry: false,
    queryFn: async () => {
      const res = await fetch(`${API_BASE}/api/v1/system/capabilities`, { credentials: "include" });
      if (!res.ok) {
        return { edition: "oss", licenseStatus: "oss", features: [] };
      }
      return res.json();
    }
  });
  const hasFeature = (feature: string) => (capabilities?.features ?? []).includes(feature);

  const { data: currentUser, isLoading: loadingMe, refetch: refetchMe } = useQuery<AuthenticatedUserDto | null>({
    queryKey: ["auth-me"],
    retry: false,
    queryFn: async () => {
      const res = await fetch(`${API_BASE}/api/v1/auth/me`, { credentials: "include" });
      if (res.status === 401 || res.status === 403) return null;
      if (!res.ok) return null;
      return res.json();
    }
  });

  const isAdmin = currentUser?.role === "Admin";
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("default");
  const [activeTab, setActiveTab] = useState<"versions" | "tenants" | "principals" | "keys" | "agent-mesh" | "enterprise">("versions");
  const [selectedVersion, setSelectedVersion] = useState<number | null>(null);
  const [diffMode, setDiffMode] = useState<boolean>(true);
  const [viewTarget, setViewTarget] = useState<"policies" | "schema">("policies");
  const [viewMode, setViewMode] = useState<"code" | "visual">("code");
  const editorRef = useRef<any>(null);
  const pendingJumpLineRef = useRef<number | null>(null);

  const [registerModalOpen, setRegisterModalOpen] = useState(false);
  const [newAppId, setNewAppId] = useState("");
  const [newAppNs, setNewAppNs] = useState("");
  const [newAppName, setNewAppName] = useState("");

  const [rollbackModalOpen, setRollbackModalOpen] = useState(false);
  const [rollbackReason, setRollbackReason] = useState("");

  const [publishOpen, setPublishOpen] = useState(false);
  const [pubSchema, setPubSchema] = useState("");
  const [pubPolicies, setPubPolicies] = useState("");
  const [pubNotes, setPubNotes] = useState("");

  // Temporary JIT Role state
  const [jitUser, setJitUser] = useState("bob");
  const [jitRole, setJitRole] = useState("EmergencyReleaseApprover");
  const [jitMins, setJitMins] = useState(30);
  const [jitReason, setJitReason] = useState("INC-4821: Urgent production asset hotfix");

  const { data: apps = [] } = useQuery<AppSummaryDto[]>({
    queryKey: ["admin-apps"],
    enabled: !!currentUser,
    queryFn: () => apiFetch("/api/v1/admin/apps")
  });

  const currentApp = apps.find((a) => a.appId === selectedAppId) || apps[0] || null;
  const effectiveAppId = currentApp?.appId ?? null;

  const { data: appPolicies = [] } = useQuery<AppPolicySummaryDto[]>({
    queryKey: ["policies", effectiveAppId],
    enabled: !!effectiveAppId,
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/policies`)
  });

  const currentPolicy =
    appPolicies.find((p) => p.policyId === selectedPolicyId) ||
    appPolicies.find((p) => p.isDefault) ||
    appPolicies[0] ||
    null;
  const effectivePolicyId = currentPolicy?.policyId ?? "default";

  const { data: versions = [] } = useQuery<PolicyVersionSummaryDto[]>({
    queryKey: ["app-versions", effectiveAppId, effectivePolicyId],
    enabled: !!effectiveAppId,
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/policies/${effectivePolicyId}/versions`)
  });

  const { data: activations = [] } = useQuery<ActivationHistoryDto[]>({
    queryKey: ["app-activations", effectiveAppId, effectivePolicyId],
    enabled: !!effectiveAppId,
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/policy-bundles/activations?policyId=${encodeURIComponent(effectivePolicyId)}`)
  });

  const { data: grants = [] } = useQuery<RoleGrantDto[]>({
    queryKey: ["app-grants", effectiveAppId],
    enabled: !!effectiveAppId && activeTab === "principals",
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/role-grants`)
  });

  const activeVerNum = versions.find((v) => v.isActive)?.version ?? null;
  const targetVerNum = selectedVersion ?? activeVerNum;

  const { data: activeDetail } = useQuery<PolicyVersionDetailDto>({
    queryKey: ["version-detail", effectiveAppId, effectivePolicyId, activeVerNum],
    enabled: !!effectiveAppId && !!activeVerNum,
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/policies/${effectivePolicyId}/versions/${activeVerNum}`)
  });

  const { data: selectedDetail } = useQuery<PolicyVersionDetailDto>({
    queryKey: ["version-detail", effectiveAppId, effectivePolicyId, targetVerNum],
    enabled: !!effectiveAppId && !!targetVerNum,
    queryFn: () => apiFetch(`/api/v1/apps/${effectiveAppId}/policies/${effectivePolicyId}/versions/${targetVerNum}`)
  });

  const parsedSchema = useMemo(
    () => parseCedarSchema(selectedDetail?.schema ?? ""),
    [selectedDetail?.schema]
  );

  const parsedPolicies = useMemo(
    () => parseCedarPolicies(selectedDetail?.policies ?? ""),
    [selectedDetail?.policies]
  );

  const activePolicies = useMemo(
    () => parseCedarPolicies(activeDetail?.policies ?? ""),
    [activeDetail?.policies]
  );

  const handleJumpToCodeLine = (line: number) => {
    setDiffMode(false);
    setViewMode("code");
    if (editorRef.current) {
      editorRef.current.revealLineInCenter(line);
      editorRef.current.setPosition({ lineNumber: line, column: 1 });
      editorRef.current.focus();
    } else {
      pendingJumpLineRef.current = line;
    }
  };

  const registerAppMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/v1/admin/apps", {
        method: "POST",
        body: JSON.stringify({ appId: newAppId, namespace: newAppNs, displayName: newAppName })
      }),
    onSuccess: () => {
      setRegisterModalOpen(false);
      setSelectedAppId(newAppId);
      setNewAppId("");
      setNewAppNs("");
      setNewAppName("");
      queryClient.invalidateQueries({ queryKey: ["admin-apps"] });
    }
  });

  const activateVersionMutation = useMutation({
    mutationFn: (version: number) =>
      apiFetch(`/api/v1/apps/${effectiveAppId}/policies/${effectivePolicyId}/versions/${version}/activate`, {
        method: "POST",
        body: JSON.stringify({ reason: rollbackReason })
      }),
    onSuccess: () => {
      setRollbackModalOpen(false);
      setRollbackReason("");
      queryClient.invalidateQueries({ queryKey: ["admin-apps"] });
      queryClient.invalidateQueries({ queryKey: ["policies", effectiveAppId] });
      queryClient.invalidateQueries({ queryKey: ["app-versions", effectiveAppId, effectivePolicyId] });
      queryClient.invalidateQueries({ queryKey: ["app-activations", effectiveAppId, effectivePolicyId] });
    }
  });

  const publishMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${effectiveAppId}/policies/${effectivePolicyId}/bundles`, {
        method: "POST",
        body: JSON.stringify({ schema: pubSchema, policies: pubPolicies, changeNotes: pubNotes })
      }),
    onSuccess: () => {
      setPublishOpen(false);
      setSelectedVersion(null);
      queryClient.invalidateQueries({ queryKey: ["admin-apps"] });
      queryClient.invalidateQueries({ queryKey: ["policies", effectiveAppId] });
      queryClient.invalidateQueries({ queryKey: ["app-versions", effectiveAppId, effectivePolicyId] });
      queryClient.invalidateQueries({ queryKey: ["app-activations", effectiveAppId, effectivePolicyId] });
    }
  });

  const grantTempRoleMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${effectiveAppId}/principals/User/${jitUser}/temporary-roles`, {
        method: "POST",
        body: JSON.stringify({ roleId: jitRole, durationMinutes: jitMins, reason: jitReason })
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["app-grants", effectiveAppId] })
  });

  const isViewingHistorical =
    selectedDetail && activeDetail && selectedDetail.version !== activeDetail.version;

  if (loadingBootstrap || loadingMe) {
    return <div className="min-h-screen bg-slate-950 text-slate-300 flex items-center justify-center text-sm">Loading Sentinel...</div>;
  }

  if (!currentUser && bootstrapStatus) {
    return (
      <AuthGate
        status={bootstrapStatus}
        apiBase={API_BASE}
        appTitle="Sentinel Admin Portal"
        onAuthenticated={() => {
          refetchBootstrap();
          refetchMe();
          queryClient.invalidateQueries();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-slate-50">
      <header className="h-14 bg-slate-900 text-white px-6 flex items-center justify-between border-b border-slate-800">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-6 h-6 text-emerald-400" />
          <span className="font-bold tracking-tight text-base">Sentinel Access Control</span>
          <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded bg-indigo-950/80 text-indigo-300 border border-indigo-700/60">
            <Lock className="w-3 h-3" /> {currentUser?.orgName}
          </span>
          <nav className="flex items-center gap-1 ml-4 bg-slate-800/80 p-1 rounded-lg border border-slate-700">
            <button
              onClick={() => setSection("apps")}
              className={`px-2.5 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                section === "apps" ? "bg-indigo-600 text-white" : "text-slate-300 hover:text-white"
              }`}
            >
              <Layers className="w-3.5 h-3.5" /> Applications
            </button>
            {isAdmin && (
              <>
                <button
                  onClick={() => setSection("org")}
                  className={`px-2.5 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                    section === "org" ? "bg-indigo-600 text-white" : "text-slate-300 hover:text-white"
                  }`}
                >
                  <Users className="w-3.5 h-3.5" /> Organization &amp; Access
                </button>
                <button
                  onClick={() => setSection("audit")}
                  className={`px-2.5 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                    section === "audit" ? "bg-indigo-600 text-white" : "text-slate-300 hover:text-white"
                  }`}
                >
                  <ClipboardList className="w-3.5 h-3.5" /> Audit Trail
                </button>
              </>
            )}
          </nav>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button
              onClick={() => setRegisterModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold transition"
            >
              <Plus className="w-4 h-4" /> Register Application
            </button>
          )}
          {currentUser && (
            <button
              onClick={() => setSecurityModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold"
              title="Security & 2FA Settings"
            >
              <Shield className={`w-3.5 h-3.5 ${currentUser.totpEnabled ? "text-emerald-400" : "text-amber-300"}`} />
              <span>{currentUser.displayName}</span>
              <span className="px-1.5 py-0.5 text-[10px] rounded bg-indigo-600/80 uppercase">{currentUser.role}</span>
            </button>
          )}
          <button
            onClick={async () => {
              await fetch(`${API_BASE}/api/v1/auth/logout`, { method: "POST", credentials: "include" });
              queryClient.clear();
              refetchMe();
            }}
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
            title="Sign Out"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </header>

      {securityModalOpen && currentUser && (
        <UserSecurityModal
          user={currentUser}
          apiFetch={apiFetch}
          onClose={() => setSecurityModalOpen(false)}
          onUserUpdated={() => refetchMe()}
        />
      )}

      {section === "org" && isAdmin ? (
        <OrganizationView apps={apps} apiFetch={apiFetch} />
      ) : section === "audit" && isAdmin ? (
        <OrgAuditTrailView orgName={currentUser?.orgName ?? "Organization"} apps={apps} apiFetch={apiFetch} />
      ) : (
      <div className="flex-1 grid grid-cols-12 divide-x divide-slate-200">
        <aside className="col-span-3 bg-white p-4 space-y-3 overflow-y-auto">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5" /> Registered Apps ({apps.length})
          </h2>
          <div className="space-y-2">
            {apps.map((app) => {
              const selected = app.appId === effectiveAppId;
              return (
                <button
                  key={app.appId}
                  onClick={() => {
                    setSelectedAppId(app.appId);
                    setSelectedPolicyId("default");
                    setSelectedVersion(null);
                  }}
                  className={`w-full text-left p-3 rounded-xl border transition ${
                    selected
                      ? "border-indigo-600 bg-indigo-50/60 shadow-xs"
                      : "border-slate-200 hover:border-slate-300 bg-white"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm text-slate-900 truncate">{app.displayName}</span>
                    <span className="shrink-0 px-2 py-0.5 text-[11px] font-mono font-bold rounded-full bg-emerald-100 text-emerald-800">
                      v{app.activeVersion} ACTIVE
                    </span>
                  </div>
                  <div className="flex items-center gap-2 mt-1 text-xs font-mono text-slate-500">
                    <span>{app.appId}</span>
                    <span>·</span>
                    <span className="text-indigo-700">{app.namespace}</span>
                  </div>
                  {app.isRolledBack && (
                    <div className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-amber-800 bg-amber-100 px-2 py-0.5 rounded">
                      <AlertTriangle className="w-3 h-3" /> Rolled back (Latest: v{app.latestVersion})
                    </div>
                  )}
                  <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                    <span>{app.totalVersions} version(s)</span>
                    <span>24h Checks: {app.metrics24h.totalChecks}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </aside>

        <main className="col-span-9 flex flex-col bg-white">
          {currentApp ? (
            <>
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-50/70">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h1 className="text-lg font-bold text-slate-900">{currentApp.displayName}</h1>
                    <span className="px-2 py-0.5 text-xs font-mono rounded bg-indigo-100 text-indigo-800">
                      namespace {currentApp.namespace}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">{currentApp.description}</p>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setActiveTab("versions")}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                      activeTab === "versions"
                        ? "bg-slate-900 text-white"
                        : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    <History className="w-3.5 h-3.5" /> Policy Versions & Rollback
                  </button>
                  <button
                    onClick={() => setActiveTab("tenants")}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                      activeTab === "tenants"
                        ? "bg-slate-900 text-white"
                        : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    <Building2 className="w-3.5 h-3.5" /> Tenants &amp; Policy Profiles
                  </button>
                  <button
                    onClick={() => setActiveTab("principals")}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                      activeTab === "principals"
                        ? "bg-slate-900 text-white"
                        : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    <KeyRound className="w-3.5 h-3.5" /> M2M & Temporary JIT Roles
                  </button>
                  <button
                    onClick={() => setActiveTab("keys")}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                      activeTab === "keys"
                        ? "bg-slate-900 text-white"
                        : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    <Key className="w-3.5 h-3.5" /> App API Keys
                  </button>
                  <button
                    onClick={() => setActiveTab("agent-mesh")}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                      activeTab === "agent-mesh"
                        ? "bg-teal-600 text-white"
                        : "bg-teal-50 border border-teal-200 text-teal-800 hover:bg-teal-100"
                    }`}
                  >
                    <Layers className="w-3.5 h-3.5" /> Agent Mesh
                  </button>
                  {capabilities?.edition === "enterprise" && (capabilities.features?.length ?? 0) > 0 && (
                    <button
                      onClick={() => setActiveTab("enterprise")}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                        activeTab === "enterprise"
                          ? "bg-indigo-600 text-white"
                          : "bg-indigo-50 border border-indigo-200 text-indigo-700 hover:bg-indigo-100"
                      }`}
                    >
                      <Shield className="w-3.5 h-3.5" /> Enterprise Suite
                    </button>
                  )}
                </div>
              </div>

              {activeTab === "enterprise" && (
                <EnterpriseSuiteTab
                  appId={currentApp.appId}
                  policyId={effectivePolicyId}
                  activeVersion={activeVerNum ?? 1}
                  currentUser={currentUser?.userId}
                  isAdmin={isAdmin}
                  enabledFeatures={capabilities?.features ?? []}
                  apiFetch={apiFetch}
                />
              )}

              {activeTab === "agent-mesh" && (
                <AgentMeshTab appId={currentApp.appId} apiFetch={apiFetch} />
              )}

              {activeTab === "keys" && (
                <AppApiKeysTab appId={currentApp.appId} apiFetch={apiFetch} />
              )}

              {activeTab === "tenants" && (
                <TenantsAndPoliciesTab appId={currentApp.appId} apiFetch={apiFetch} />
              )}

              {activeTab === "versions" && (
                <div className="flex-1 grid grid-cols-12 divide-x divide-slate-200">
                  <div className="col-span-4 p-4 space-y-4 overflow-y-auto">
                    {hasFeature("four-eyes-approval") && (
                      <FourEyesGovernanceBar
                        appId={currentApp.appId}
                        policyId={effectivePolicyId}
                        selectedVersion={targetVerNum}
                        currentUser={currentUser?.userId}
                        isAdmin={isAdmin}
                        apiFetch={apiFetch}
                        onApproved={() => {
                          queryClient.invalidateQueries({ queryKey: ["versions", effectiveAppId, effectivePolicyId] });
                          queryClient.invalidateQueries({ queryKey: ["policies", effectiveAppId] });
                          queryClient.invalidateQueries({ queryKey: ["activations", effectiveAppId] });
                        }}
                        onInspectDiff={(polId, targetVer) => {
                          setSelectedPolicyId(polId);
                          setSelectedVersion(targetVer);
                          setViewTarget("policies");
                          setDiffMode(true);
                          setViewMode("visual");
                        }}
                      />
                    )}
                    {/* Policy Profile Selector (shows all policies registered under this app) */}
                    <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5">
                      <div className="flex items-center justify-between">
                        <label className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                          Policy Profile ({appPolicies.length})
                        </label>
                        {currentPolicy && (
                          <span className="text-[11px] font-semibold text-indigo-700">
                            {currentPolicy.assignedTenantCount} tenant(s)
                          </span>
                        )}
                      </div>
                      <select
                        value={effectivePolicyId}
                        onChange={(e) => {
                          setSelectedPolicyId(e.target.value);
                          setSelectedVersion(null);
                        }}
                        className="w-full px-2.5 py-1.5 text-xs font-mono font-semibold border border-slate-300 rounded-md bg-white text-slate-900"
                      >
                        {appPolicies.map((p) => (
                          <option key={p.policyId} value={p.policyId}>
                            {p.policyId}{p.isDefault ? " (default)" : ""} — v{p.activeVersion} active ({p.totalVersions} ver)
                          </option>
                        ))}
                      </select>
                      {currentPolicy?.description && (
                        <p className="text-[11px] text-slate-500">{currentPolicy.description}</p>
                      )}
                    </div>

                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                        Immutable Versions ({effectivePolicyId})
                      </span>
                      <button
                        onClick={() => {
                          setPubSchema(activeDetail?.schema ?? `namespace ${currentApp.namespace} {\n  entity Role;\n  entity User in [Role];\n  entity Asset;\n  action "View" appliesTo { principal: [User], resource: [Asset] };\n}`);
                          setPubPolicies(activeDetail?.policies ?? "");
                          setPubNotes("");
                          setPublishOpen(true);
                        }}
                        className="text-xs font-semibold text-indigo-600 hover:text-indigo-800"
                      >
                        + Publish Next (v{(currentPolicy?.latestVersion ?? 0) + 1})
                      </button>
                    </div>

                    {versions.length === 0 ? (
                      <div className="p-4 text-center text-xs text-slate-500 border border-dashed border-slate-300 rounded-lg">
                        No versions published for <code className="font-mono">{effectivePolicyId}</code> yet. Click <strong>+ Publish Next (v1)</strong> above to create the first version.
                      </div>
                    ) : (
                    <div className="space-y-2">
                      {versions.map((v) => (
                        <button
                          key={v.version}
                          onClick={() => setSelectedVersion(v.version)}
                          className={`w-full text-left p-3 rounded-lg border transition ${
                            targetVerNum === v.version
                              ? "border-indigo-600 bg-indigo-50/40"
                              : "border-slate-200 hover:border-slate-300"
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-mono font-bold text-sm">v{v.version}</span>
                            <div className="flex items-center gap-1">
                              {v.isActive && (
                                <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-emerald-100 text-emerald-800">
                                  ACTIVE
                                </span>
                              )}
                              {v.isLatest && !v.isActive && (
                                <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-slate-200 text-slate-700">
                                  LATEST
                                </span>
                              )}
                            </div>
                          </div>
                          <p className="text-xs text-slate-600 mt-1 line-clamp-2">
                            {v.changeNotes || "Policy bundle update"}
                          </p>
                          <p className="text-[11px] text-slate-400 mt-1 font-mono">
                            {v.checksumSha256.slice(0, 12)} · {v.createdBy}
                          </p>
                        </button>
                      ))}
                    </div>
                    )}

                    {activations.length > 0 && (
                      <div className="pt-4 border-t border-slate-200 space-y-2">
                        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
                          Activation & Rollback Audit Log
                        </h3>
                        {activations.slice(0, 6).map((act) => (
                          <div key={act.activationId} className="text-xs p-2.5 rounded bg-slate-50 border border-slate-200">
                            <div className="flex items-center justify-between font-semibold">
                              <span className={act.actionType === "Rollback" ? "text-amber-700" : "text-emerald-700"}>
                                {act.actionType}: v{act.fromVersion} → v{act.toVersion}
                              </span>
                              <span className="text-[10px] text-slate-400">{act.actedBy}</span>
                            </div>
                            <p className="text-[11px] text-slate-600 mt-0.5">{act.reason}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="col-span-8 flex flex-col">
                    <div className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
                      <div className="flex items-center gap-3">
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => setViewTarget("policies")}
                            className={`px-2.5 py-1 text-xs font-semibold rounded ${
                              viewTarget === "policies" ? "bg-indigo-600 text-white" : "text-slate-600 hover:bg-slate-200/70"
                            }`}
                          >
                            Policies (.cedar)
                          </button>
                          <button
                            onClick={() => setViewTarget("schema")}
                            className={`px-2.5 py-1 text-xs font-semibold rounded ${
                              viewTarget === "schema" ? "bg-indigo-600 text-white" : "text-slate-600 hover:bg-slate-200/70"
                            }`}
                          >
                            Schema (.cedarschema)
                          </button>
                        </div>

                        <div className="h-4 w-px bg-slate-300" />

                        <div className="inline-flex rounded-md border border-slate-200 bg-white p-0.5">
                          <button
                            onClick={() => setViewMode("code")}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold rounded transition ${
                              viewMode === "code"
                                ? "bg-slate-900 text-white"
                                : "text-slate-600 hover:text-slate-900"
                            }`}
                          >
                            <Code2 className="w-3.5 h-3.5" /> Code
                          </button>
                          <button
                            onClick={() => {
                              setViewMode("visual");
                            }}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold rounded transition ${
                              viewMode === "visual"
                                ? "bg-indigo-600 text-white"
                                : "text-slate-600 hover:text-slate-900"
                            }`}
                          >
                            <Eye className="w-3.5 h-3.5" /> Visual
                          </button>
                        </div>
                      </div>

                      {isViewingHistorical && activeDetail && selectedDetail && (
                        <div className="flex items-center gap-3">
                          <label className="flex items-center gap-1.5 text-xs font-medium text-slate-700">
                            <input
                              type="checkbox"
                              checked={diffMode}
                              onChange={(e) => {
                                setDiffMode(e.target.checked);
                              }}
                            />
                            Diff vs Active (v{activeDetail.version})
                          </label>
                          <button
                            onClick={() => setRollbackModalOpen(true)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-amber-600 hover:bg-amber-700 rounded-md shadow-xs"
                          >
                            <RotateCcw className="w-3.5 h-3.5" /> Set v{selectedDetail.version} as Active
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="flex-1 min-h-[480px] flex flex-col">
                      {isViewingHistorical && diffMode && activeDetail && selectedDetail ? (
                        viewMode === "visual" && viewTarget === "policies" ? (
                          <PolicyVisualDiffView
                            baseVersion={activeDetail.version}
                            targetVersion={selectedDetail.version}
                            basePolicies={activePolicies}
                            targetPolicies={parsedPolicies}
                          />
                        ) : (
                          <DiffEditor
                            beforeMount={registerCedarLanguage}
                            language="cedar"
                            original={viewTarget === "policies" ? activeDetail.policies : activeDetail.schema}
                            modified={viewTarget === "policies" ? selectedDetail.policies : selectedDetail.schema}
                            options={{ readOnly: true, renderSideBySide: true, minimap: { enabled: false } }}
                          />
                        )
                      ) : viewMode === "visual" ? (
                        viewTarget === "schema" ? (
                          <SchemaGraphView schema={parsedSchema} />
                        ) : (
                          <PolicyVisualView
                            policies={parsedPolicies}
                            schema={parsedSchema}
                            onJumpToLine={handleJumpToCodeLine}
                          />
                        )
                      ) : (
                        <Editor
                          beforeMount={registerCedarLanguage}
                          onMount={(editor) => {
                            editorRef.current = editor;
                            if (pendingJumpLineRef.current !== null) {
                              const line = pendingJumpLineRef.current;
                              pendingJumpLineRef.current = null;
                              editor.revealLineInCenter(line);
                              editor.setPosition({ lineNumber: line, column: 1 });
                              editor.focus();
                            }
                          }}
                          language="cedar"
                          value={
                            viewTarget === "policies"
                              ? selectedDetail?.policies ?? ""
                              : selectedDetail?.schema ?? ""
                          }
                          options={{ readOnly: true, minimap: { enabled: false }, fontSize: 13 }}
                        />
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "principals" && (
                <div className="p-6 grid grid-cols-12 gap-6">
                  <div className="col-span-5 border border-slate-200 rounded-xl p-5 space-y-3 h-fit">
                    <h3 className="text-sm font-bold flex items-center gap-2">
                      <Clock className="w-4 h-4 text-indigo-600" /> Grant Short-Lived Temporary (JIT) Role
                    </h3>
                    <p className="text-xs text-slate-500">
                      Temporary roles take effect immediately and are excluded at the exact millisecond{" "}
                      <code>expiresAtUtc</code> passes (zero cron drift).
                    </p>
                    <div className="space-y-2">
                      <label className="block text-xs font-semibold">User Principal ID</label>
                      <input
                        value={jitUser}
                        onChange={(e) => setJitUser(e.target.value)}
                        className="w-full border rounded-md px-3 py-1.5 text-sm font-mono"
                      />
                      <label className="block text-xs font-semibold">Temporary Role Name</label>
                      <input
                        value={jitRole}
                        onChange={(e) => setJitRole(e.target.value)}
                        className="w-full border rounded-md px-3 py-1.5 text-sm font-mono"
                      />
                      <label className="block text-xs font-semibold">Duration (Minutes)</label>
                      <input
                        type="number"
                        min={1}
                        max={4320}
                        value={jitMins}
                        onChange={(e) => setJitMins(Number(e.target.value))}
                        className="w-full border rounded-md px-3 py-1.5 text-sm"
                      />
                      <label className="block text-xs font-semibold">Ticket / Justification</label>
                      <input
                        value={jitReason}
                        onChange={(e) => setJitReason(e.target.value)}
                        className="w-full border rounded-md px-3 py-1.5 text-sm"
                      />
                    </div>
                    <button
                      onClick={() => grantTempRoleMutation.mutate()}
                      disabled={grantTempRoleMutation.isPending}
                      className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold"
                    >
                      {grantTempRoleMutation.isPending ? "Granting..." : "Grant Temporary Role"}
                    </button>
                  </div>

                  <div className="col-span-7 border border-slate-200 rounded-xl p-5 space-y-3">
                    <h3 className="text-sm font-bold">Active & Historical Role Grants ({grants.length})</h3>
                    <div className="space-y-2 max-h-[460px] overflow-y-auto">
                      {grants.map((g) => (
                        <div
                          key={g.grantId}
                          className="p-3 rounded-lg border border-slate-200 flex items-center justify-between text-xs"
                        >
                          <div>
                            <div className="font-mono font-semibold text-slate-900">
                              {g.principalType}::"{g.principalId}" → Role::"{g.roleId}"
                            </div>
                            <div className="text-slate-500 mt-0.5">
                              {g.grantType} · {g.reason || "Assigned role"}
                            </div>
                          </div>
                          <div className="text-right">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                g.status === "Active"
                                  ? "bg-emerald-100 text-emerald-800"
                                  : "bg-slate-200 text-slate-600"
                              }`}
                            >
                              {g.status}
                            </span>
                            {g.remainingSeconds != null && g.status === "Active" && (
                              <div className="text-[11px] font-mono text-amber-700 mt-1">
                                {Math.ceil(g.remainingSeconds / 60)}m remaining
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-sm text-slate-400">
              Select or register an application to inspect policies.
            </div>
          )}
        </main>
      </div>
      )}

      {rollbackModalOpen && selectedDetail && activeDetail && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl max-w-md w-full p-6 space-y-4 shadow-xl">
            <h3 className="text-base font-bold">
              Activate Policy Version v{selectedDetail.version} for {currentApp?.displayName}?
            </h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Live <code>/can</code> and <code>/permissions</code> evaluations will immediately switch from{" "}
              <strong>v{activeDetail.version}</strong> to <strong>v{selectedDetail.version}</strong> across all clustered
              pods. Version v{activeDetail.version} remains preserved in history.
            </p>
            <textarea
              rows={3}
              value={rollbackReason}
              onChange={(e) => setRollbackReason(e.target.value)}
              placeholder="Mandatory audit reason..."
              className="w-full border rounded-lg p-2.5 text-xs"
            />
            <div className="flex justify-end gap-2">
              <button onClick={() => setRollbackModalOpen(false)} className="px-3 py-1.5 text-xs border rounded-md">
                Cancel
              </button>
              <button
                disabled={!rollbackReason.trim() || activateVersionMutation.isPending}
                onClick={() => activateVersionMutation.mutate(selectedDetail.version)}
                className="px-4 py-1.5 text-xs font-semibold text-white bg-amber-600 rounded-md disabled:opacity-50"
              >
                Confirm Activate v{selectedDetail.version}
              </button>
            </div>
          </div>
        </div>
      )}

      {publishOpen && currentApp && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl max-w-3xl w-full p-6 space-y-3 shadow-xl">
            <h3 className="text-base font-bold">
              Publish New Policy Bundle for {currentApp.displayName} (Server assigns v{currentApp.latestVersion + 1})
            </h3>
            <input
              value={pubNotes}
              onChange={(e) => setPubNotes(e.target.value)}
              placeholder="Change notes..."
              className="w-full border rounded-md px-3 py-1.5 text-xs"
            />
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold block mb-1">Schema (.cedarschema)</label>
                <textarea
                  rows={10}
                  value={pubSchema}
                  onChange={(e) => setPubSchema(e.target.value)}
                  className="w-full border rounded-md p-2 text-xs font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-semibold block mb-1">Policies (.cedar)</label>
                <textarea
                  rows={10}
                  value={pubPolicies}
                  onChange={(e) => setPubPolicies(e.target.value)}
                  className="w-full border rounded-md p-2 text-xs font-mono"
                />
              </div>
            </div>
            {publishMutation.isError && (
              <p className="text-xs text-rose-600">{(publishMutation.error as Error).message}</p>
            )}
            <div className="flex justify-end gap-2">
              <button onClick={() => setPublishOpen(false)} className="px-3 py-1.5 text-xs border rounded-md">
                Cancel
              </button>
              <button
                onClick={() => publishMutation.mutate()}
                disabled={publishMutation.isPending}
                className="px-4 py-1.5 text-xs font-semibold text-white bg-indigo-600 rounded-md"
              >
                Validate & Publish
              </button>
            </div>
          </div>
        </div>
      )}

      {registerModalOpen && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
          <div className="bg-white rounded-xl max-w-md w-full p-6 space-y-3 shadow-xl">
            <h3 className="text-base font-bold">Register New Platform Application</h3>
            <input
              value={newAppId}
              onChange={(e) => setNewAppId(e.target.value)}
              placeholder="appId (e.g. app_logistics_01)"
              className="w-full border rounded-md px-3 py-1.5 text-xs font-mono"
            />
            <input
              value={newAppNs}
              onChange={(e) => setNewAppNs(e.target.value)}
              placeholder="Cedar Namespace (e.g. LogisticsApp)"
              className="w-full border rounded-md px-3 py-1.5 text-xs font-mono"
            />
            <input
              value={newAppName}
              onChange={(e) => setNewAppName(e.target.value)}
              placeholder="Display Name"
              className="w-full border rounded-md px-3 py-1.5 text-xs"
            />
            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setRegisterModalOpen(false)} className="px-3 py-1.5 text-xs border rounded-md">
                Cancel
              </button>
              <button
                onClick={() => registerAppMutation.mutate()}
                disabled={!newAppId || !newAppNs}
                className="px-4 py-1.5 text-xs font-semibold text-white bg-emerald-600 rounded-md disabled:opacity-50"
              >
                Register
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
