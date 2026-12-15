import React, { useMemo, useRef, useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { DiffEditor, Editor } from "@monaco-editor/react";
import {
  RotateCcw,
  Plus,
  Clock,
  AlertTriangle,
  Code2,
  Eye,
  Menu,
  ChevronRight,
  Sun,
  Moon,
  HelpCircle
} from "lucide-react";
import { Sidebar, AppTabId, SectionId } from "./components/Sidebar";
import { SpotlightTour } from "./components/SpotlightTour";
import { useTheme } from "./hooks/useTheme";
import { useSpotlightTour } from "./tour/useSpotlightTour";
import { TourScreenId } from "./tour/tourSteps";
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

function generateRandomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLen; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function generateW3cTraceparent(): string {
  return `00-${generateRandomHex(16)}-${generateRandomHex(8)}-01`;
}

function buildAuthHeaders(extra?: HeadersInit): HeadersInit {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    traceparent: generateW3cTraceparent()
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
  const { theme, isDark, toggleTheme } = useTheme();
  const [section, setSection] = useState<SectionId>("apps");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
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
  const [activeTab, setActiveTab] = useState<AppTabId>("versions");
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

  const currentTourScreen: TourScreenId =
    section === "org" ? "org" : section === "audit" ? "audit" : activeTab;

  const tour = useSpotlightTour(currentTourScreen, !!currentUser);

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

  const activeTabLabelMap: Record<AppTabId, string> = {
    versions: "Policy Versions",
    tenants: "Tenants & Profiles",
    principals: "M2M & JIT Roles",
    keys: "API Keys",
    "agent-mesh": "Agent Mesh",
    enterprise: "Enterprise"
  };

  const handleSignOut = async () => {
    await fetch(`${API_BASE}/api/v1/auth/logout`, { method: "POST", credentials: "include" });
    queryClient.clear();
    refetchMe();
  };

  return (
    <div className="sentinel-shell min-h-screen flex bg-white dark:bg-[#111318] text-gray-900 dark:text-gray-100">
      <Sidebar
        apps={apps}
        currentApp={currentApp}
        section={section}
        activeTab={activeTab}
        isAdmin={isAdmin}
        currentUser={currentUser ?? null}
        capabilities={capabilities}
        theme={theme}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileNavOpen}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        onCloseMobile={() => setMobileNavOpen(false)}
        onSelectApp={(appId) => {
          setSection("apps");
          setSelectedAppId(appId);
          setSelectedPolicyId("default");
          setSelectedVersion(null);
        }}
        onSelectAppTab={(tab) => {
          setSection("apps");
          setActiveTab(tab);
        }}
        onSelectSection={(nextSection) => setSection(nextSection)}
        onRegisterApp={() => setRegisterModalOpen(true)}
        onOpenSecurity={() => setSecurityModalOpen(true)}
        onSignOut={handleSignOut}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Top Breadcrumb Bar */}
        <header className="sentinel-topbar h-[52px] px-4 lg:px-6 bg-white dark:bg-[#13161C] border-b border-gray-200 dark:border-[#262A33] flex items-center justify-between gap-3 sticky top-0 z-30 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-[#1D212A]"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>

            <nav className="flex items-center gap-1.5 text-[13px] min-w-0" aria-label="Breadcrumb">
              <span className="text-gray-500 dark:text-gray-400 truncate max-w-[140px] sm:max-w-none">
                {currentUser?.orgName || "Organization"}
              </span>
              <ChevronRight className="w-3.5 h-3.5 text-gray-300 dark:text-gray-600 shrink-0" />
              {section === "org" ? (
                <span className="font-medium text-gray-900 dark:text-gray-100 truncate">
                  Members &amp; Access
                </span>
              ) : section === "audit" ? (
                <span className="font-medium text-gray-900 dark:text-gray-100 truncate">
                  Audit Trail
                </span>
              ) : currentApp ? (
                <>
                  <span className="text-gray-500 dark:text-gray-400 truncate max-w-[140px] sm:max-w-[200px]">
                    {currentApp.displayName}
                  </span>
                  <ChevronRight className="w-3.5 h-3.5 text-gray-300 dark:text-gray-600 shrink-0" />
                  <span className="font-medium text-gray-900 dark:text-gray-100 truncate">
                    {activeTabLabelMap[activeTab]}
                  </span>
                  <span className="hidden md:inline-flex items-center gap-1.5 ml-1.5 px-2 py-0.5 text-[11px] font-mono rounded-full bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300 border border-emerald-200/80 dark:border-emerald-500/30 shrink-0">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    v{currentApp.activeVersion}
                  </span>
                  {currentApp.isRolledBack && (
                    <span className="hidden xl:inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded-full bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300 border border-amber-200/80 dark:border-amber-500/30 shrink-0">
                      <AlertTriangle className="w-3 h-3" /> Rolled back
                    </span>
                  )}
                </>
              ) : (
                <span className="font-medium text-gray-900 dark:text-gray-100">Applications</span>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={tour.replayCurrentScreen}
              data-testid="topbar-tour-replay"
              className="p-2 rounded-md border border-gray-200 dark:border-[#262A33] bg-white dark:bg-[#161920] text-gray-500 dark:text-gray-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-gray-50 dark:hover:bg-[#1D212A] transition"
              title="Replay guided tour for this screen"
              aria-label="Replay guided tour for this screen"
            >
              <HelpCircle className="w-4 h-4" />
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              data-testid="topbar-theme-toggle"
              className="p-2 rounded-md border border-gray-200 dark:border-[#262A33] bg-white dark:bg-[#161920] text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-gray-100 hover:bg-gray-50 dark:hover:bg-[#1D212A] transition"
              title={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
              aria-label={isDark ? "Switch to Light Mode" : "Switch to Dark Mode"}
            >
              {isDark ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-gray-600" />}
            </button>

            {isAdmin && (
              <button
                type="button"
                onClick={() => setRegisterModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium transition"
              >
                <Plus className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Register application</span>
              </button>
            )}
          </div>
        </header>

        {securityModalOpen && currentUser && (
          <div className="sentinel-themed-modal">
            <UserSecurityModal
              user={currentUser}
              apiFetch={apiFetch}
              onClose={() => setSecurityModalOpen(false)}
              onUserUpdated={() => refetchMe()}
            />
          </div>
        )}

        <main
          data-tour="main-workspace"
          className="sentinel-main-canvas sentinel-themed-surface flex-1 min-w-0 flex flex-col bg-white dark:bg-[#111318]"
        >
          {section === "org" && isAdmin ? (
            <OrganizationView apps={apps} apiFetch={apiFetch} />
          ) : section === "audit" && isAdmin ? (
            <OrgAuditTrailView orgName={currentUser?.orgName ?? "Organization"} apps={apps} apiFetch={apiFetch} />
          ) : currentApp ? (
            <div className="flex-1 flex flex-col bg-white dark:bg-[#111318]">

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
                  <div data-tour="versions-sidebar" className="col-span-4 p-4 space-y-4 overflow-y-auto">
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
                    <div
                      data-tour="versions-toolbar"
                      className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between bg-slate-50"
                    >
                      <div className="flex items-center gap-3">
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => setViewTarget("policies")}
                            className={`px-2.5 py-1 text-xs font-medium rounded-md transition ${
                              viewTarget === "policies" ? "bg-blue-600 text-white" : "text-slate-600 hover:bg-slate-200/70"
                            }`}
                          >
                            Policies (.cedar)
                          </button>
                          <button
                            type="button"
                            onClick={() => setViewTarget("schema")}
                            className={`px-2.5 py-1 text-xs font-medium rounded-md transition ${
                              viewTarget === "schema" ? "bg-blue-600 text-white" : "text-slate-600 hover:bg-slate-200/70"
                            }`}
                          >
                            Schema (.cedarschema)
                          </button>
                        </div>

                        <div className="h-4 w-px bg-slate-300" />

                        <div className="inline-flex rounded-md border border-slate-200 bg-white p-0.5">
                          <button
                            type="button"
                            onClick={() => setViewMode("code")}
                            className={`inline-flex items-center gap-1 px-2.5 py-0.5 text-xs font-medium rounded transition ${
                              viewMode === "code"
                                ? "bg-slate-900 text-white"
                                : "text-slate-600 hover:text-slate-900"
                            }`}
                          >
                            <Code2 className="w-3.5 h-3.5" /> Code
                          </button>
                          <button
                            type="button"
                            onClick={() => setViewMode("visual")}
                            className={`inline-flex items-center gap-1 px-2.5 py-0.5 text-xs font-medium rounded transition ${
                              viewMode === "visual"
                                ? "bg-blue-600 text-white"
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
                            type="button"
                            onClick={() => setRollbackModalOpen(true)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-amber-600 hover:bg-amber-700 rounded-md"
                          >
                            <RotateCcw className="w-3.5 h-3.5" /> Set v{selectedDetail.version} as Active
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="flex-1 min-h-[480px] flex flex-col">
                      {viewMode === "visual" ? (
                        viewTarget === "schema" ? (
                          <SchemaGraphView schema={parsedSchema} />
                        ) : isViewingHistorical && diffMode && activeDetail && selectedDetail ? (
                          <PolicyVisualDiffView
                            baseVersion={activeDetail.version}
                            targetVersion={selectedDetail.version}
                            basePolicies={activePolicies}
                            targetPolicies={parsedPolicies}
                          />
                        ) : (
                          <PolicyVisualView
                            policies={parsedPolicies}
                            schema={parsedSchema}
                            onJumpToLine={handleJumpToCodeLine}
                          />
                        )
                      ) : isViewingHistorical && diffMode && activeDetail && selectedDetail ? (
                        <DiffEditor
                          beforeMount={registerCedarLanguage}
                          language="cedar"
                          theme={isDark ? "vs-dark" : "vs"}
                          original={viewTarget === "policies" ? activeDetail.policies : activeDetail.schema}
                          modified={viewTarget === "policies" ? selectedDetail.policies : selectedDetail.schema}
                          options={{ readOnly: true, renderSideBySide: true, minimap: { enabled: false } }}
                        />
                      ) : (
                        <Editor
                          beforeMount={registerCedarLanguage}
                          theme={isDark ? "vs-dark" : "vs"}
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
                  <div data-tour="jit-grant-panel" className="col-span-5 border border-slate-200 rounded-xl p-5 space-y-3 h-fit">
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
            </div>
          ) : (
            <div className="flex-1 flex items-center justify-center text-sm text-slate-400">
              Select or register an application to inspect policies.
            </div>
          )}
        </main>
      </div>

      {rollbackModalOpen && selectedDetail && activeDetail && (
        <div className="sentinel-themed-modal fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 z-50">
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
        <div className="sentinel-themed-modal fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 z-50">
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
        <div className="sentinel-themed-modal fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4 z-50">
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
      <SpotlightTour
        isOpen={tour.isOpen}
        step={tour.currentStep}
        stepIndex={tour.stepIndex}
        totalSteps={tour.totalSteps}
        onNext={tour.nextStep}
        onPrev={tour.prevStep}
        onSkipAll={tour.skipAllTours}
      />
    </div>
  );
};
