import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Users, ShieldCheck, Globe, Plus, Trash2, RotateCcw } from "lucide-react";
import {
  AppKeyPolicyStatementDto,
  AppSummaryDto,
  OidcProviderDto,
  OrgUserDto,
  SentinelAccessPolicyDto
} from "../cedar";

interface Props {
  apps: AppSummaryDto[];
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

const RESOURCES = ["policies", "tenants", "entities", "roles", "audit", "keys", "authorize", "playground", "*"];
const ACTIONS = ["read", "write", "activate", "delete", "generate", "check", "explain", "*"];

export const OrganizationView: React.FC<Props> = ({ apps, apiFetch }) => {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<"users" | "policies" | "oidc">("users");

  // New User state
  const [uId, setUId] = useState("");
  const [uEmail, setUEmail] = useState("");
  const [uName, setUName] = useState("");
  const [uRole, setURole] = useState<"Admin" | "Developer">("Developer");
  const [uPassword, setUPassword] = useState("");
  const [uApps, setUApps] = useState<string[]>([]);
  const [uPolicies, setUPolicies] = useState<string[]>(["default-policy-developer"]);

  // New Access Policy state
  const [pId, setPId] = useState("");
  const [pName, setPName] = useState("");
  const [pDesc, setPDesc] = useState("");
  const [pStmts, setPStmts] = useState<AppKeyPolicyStatementDto[]>([
    { effect: "Allow", resources: ["policies", "tenants", "entities"], actions: ["read", "write", "activate"] }
  ]);

  // New OIDC Provider state
  const [oId, setOId] = useState("");
  const [oName, setOName] = useState("");
  const [oType, setOType] = useState("Okta");
  const [oIssuer, setOIssuer] = useState("");
  const [oClientId, setOClientId] = useState("");
  const [oClientSecret, setOClientSecret] = useState("");
  const [oAutoProv, setOAutoProv] = useState(true);
  const [oDefaultApps, setODefaultApps] = useState<string[]>([]);
  const [oDefaultPols, setODefaultPols] = useState<string[]>(["default-policy-developer"]);

  const { data: users = [] } = useQuery<OrgUserDto[]>({
    queryKey: ["org-users"],
    queryFn: () => apiFetch("/api/v1/org/users")
  });

  const { data: accessPolicies = [] } = useQuery<SentinelAccessPolicyDto[]>({
    queryKey: ["org-access-policies"],
    queryFn: () => apiFetch("/api/v1/org/access-policies")
  });

  const { data: oidcProviders = [] } = useQuery<OidcProviderDto[]>({
    queryKey: ["org-oidc-providers"],
    queryFn: () => apiFetch("/api/v1/org/oidc-providers")
  });

  const createUserMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/v1/org/users", {
        method: "POST",
        body: JSON.stringify({
          userId: uId.trim(),
          email: uEmail.trim(),
          displayName: uName.trim(),
          role: uRole,
          password: uPassword,
          assignedAppIds: uRole === "Developer" ? uApps : [],
          assignedAccessPolicyIds: uRole === "Developer" ? uPolicies : []
        })
      }),
    onSuccess: () => {
      setUId(""); setUEmail(""); setUName(""); setUPassword("");
      queryClient.invalidateQueries({ queryKey: ["org-users"] });
    }
  });

  const updateUserMut = useMutation({
    mutationFn: ({ userId, body }: { userId: string; body: Record<string, unknown> }) =>
      apiFetch(`/api/v1/org/users/${encodeURIComponent(userId)}`, { method: "PUT", body: JSON.stringify(body) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["org-users"] })
  });

  const reset2faMut = useMutation({
    mutationFn: (userId: string) => apiFetch(`/api/v1/org/users/${encodeURIComponent(userId)}/reset-2fa`, { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["org-users"] })
  });

  const savePolicyMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/v1/org/access-policies", {
        method: "POST",
        body: JSON.stringify({
          accessPolicyId: pId.trim(),
          displayName: pName.trim(),
          description: pDesc.trim() || null,
          policy: { statements: pStmts }
        })
      }),
    onSuccess: () => {
      setPId(""); setPName(""); setPDesc("");
      queryClient.invalidateQueries({ queryKey: ["org-access-policies"] });
    }
  });

  const deletePolicyMut = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/v1/org/access-policies/${encodeURIComponent(id)}`, { method: "DELETE" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["org-access-policies"] })
  });

  const saveOidcMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/v1/org/oidc-providers", {
        method: "POST",
        body: JSON.stringify({
          providerId: oId.trim(),
          displayName: oName.trim(),
          providerType: oType,
          issuerUrl: oIssuer.trim(),
          clientId: oClientId.trim(),
          clientSecret: oClientSecret.trim() || null,
          enabled: true,
          autoProvisionUsers: oAutoProv,
          defaultAppIds: oDefaultApps,
          defaultAccessPolicyIds: oDefaultPols
        })
      }),
    onSuccess: () => {
      setOId(""); setOName(""); setOIssuer(""); setOClientId(""); setOClientSecret("");
      queryClient.invalidateQueries({ queryKey: ["org-oidc-providers"] });
    }
  });

  const deleteOidcMut = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/v1/org/oidc-providers/${encodeURIComponent(id)}`, { method: "DELETE" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["org-oidc-providers"] })
  });

  const toggleArr = (arr: string[], val: string, setter: (v: string[]) => void) =>
    setter(arr.includes(val) ? arr.filter((x) => x !== val) : [...arr, val]);

  return (
    <div className="flex-1 p-6 space-y-5 overflow-y-auto bg-slate-50">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Organization, Access Policies &amp; Federated SSO</h2>
          <p className="text-xs text-slate-500">
            Onboard Admins and Developers, manage reusable Sentinel Access Policies, and connect Okta / Azure B2C / AWS Cognito SSO.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setTab("users")}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 ${tab === "users" ? "bg-slate-900 text-white" : "bg-white border border-slate-200 text-slate-600"}`}
          >
            <Users className="w-3.5 h-3.5" /> Users ({users.length})
          </button>
          <button
            onClick={() => setTab("policies")}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 ${tab === "policies" ? "bg-slate-900 text-white" : "bg-white border border-slate-200 text-slate-600"}`}
          >
            <ShieldCheck className="w-3.5 h-3.5" /> Sentinel Access Policies ({accessPolicies.length})
          </button>
          <button
            onClick={() => setTab("oidc")}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 ${tab === "oidc" ? "bg-slate-900 text-white" : "bg-white border border-slate-200 text-slate-600"}`}
          >
            <Globe className="w-3.5 h-3.5" /> Federated OIDC SSO ({oidcProviders.length})
          </button>
        </div>
      </div>

      {/* TAB 1: USERS */}
      {tab === "users" && (
        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-5 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Onboard Admin or Developer</h3>
            <div className="grid grid-cols-2 gap-2.5">
              <input value={uId} onChange={(e) => setUId(e.target.value)} placeholder="User ID (e.g. dev_jane)" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
              <input value={uName} onChange={(e) => setUName(e.target.value)} placeholder="Display Name" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
            </div>
            <input value={uEmail} onChange={(e) => setUEmail(e.target.value)} placeholder="Email (e.g. jane@company.com)" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
            <div className="grid grid-cols-2 gap-2.5">
              <select value={uRole} onChange={(e) => setURole(e.target.value as any)} className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white">
                <option value="Developer">Developer (App &amp; Policy Scoped)</option>
                <option value="Admin">Admin (Full Org Control)</option>
              </select>
              <input type="password" value={uPassword} onChange={(e) => setUPassword(e.target.value)} placeholder="Initial Password (8+ chars)" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
            </div>

            {uRole === "Developer" && (
              <>
                <div>
                  <div className="text-xs font-semibold text-slate-700 mb-1">Assigned Applications</div>
                  <div className="flex flex-wrap gap-1.5">
                    {apps.map((a) => (
                      <button
                        key={a.appId}
                        type="button"
                        onClick={() => toggleArr(uApps, a.appId, setUApps)}
                        className={`px-2 py-1 rounded text-[11px] font-mono border ${uApps.includes(a.appId) ? "bg-indigo-600 text-white border-indigo-600" : "bg-white text-slate-600 border-slate-300"}`}
                      >
                        {a.appId}
                      </button>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-700 mb-1">Assigned Sentinel Access Policies</div>
                  <div className="flex flex-wrap gap-1.5">
                    {accessPolicies.map((p) => (
                      <button
                        key={p.accessPolicyId}
                        type="button"
                        onClick={() => toggleArr(uPolicies, p.accessPolicyId, setUPolicies)}
                        className={`px-2 py-1 rounded text-[11px] font-semibold border ${uPolicies.includes(p.accessPolicyId) ? "bg-emerald-600 text-white border-emerald-600" : "bg-white text-slate-600 border-slate-300"}`}
                      >
                        {p.displayName}
                      </button>
                    ))}
                  </div>
                </div>
              </>
            )}

            {createUserMut.isError && <div className="text-xs text-rose-600">{(createUserMut.error as Error).message}</div>}
            <button
              type="button"
              disabled={!uId.trim() || !uEmail.trim() || !uPassword || createUserMut.isPending}
              onClick={() => createUserMut.mutate()}
              className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Create {uRole}
            </button>
          </div>

          <div className="col-span-7 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Organization Members</h3>
            <div className="space-y-2.5">
              {users.map((u) => (
                <div key={u.userId} className="p-3.5 rounded-xl border border-slate-200 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-sm text-slate-900">{u.displayName}</span>
                        <span className={`px-2 py-0.5 text-[10px] font-bold rounded-full ${u.role === "Admin" ? "bg-indigo-100 text-indigo-800" : "bg-emerald-100 text-emerald-800"}`}>{u.role.toUpperCase()}</span>
                        <span className={`px-2 py-0.5 text-[10px] font-bold rounded-full ${u.status === "Active" ? "bg-slate-100 text-slate-700" : "bg-rose-100 text-rose-800"}`}>{u.status}</span>
                        {u.totpEnabled && <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-amber-100 text-amber-800">2FA ON</span>}
                      </div>
                      <div className="text-[11px] text-slate-500 font-mono">{u.userId} · {u.email} · auth: {u.authProvider}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {u.totpEnabled && (
                        <button onClick={() => reset2faMut.mutate(u.userId)} className="px-2 py-1 text-[11px] rounded border border-amber-300 text-amber-800 hover:bg-amber-50 inline-flex items-center gap-1">
                          <RotateCcw className="w-3 h-3" /> Reset 2FA
                        </button>
                      )}
                      <button
                        onClick={() => updateUserMut.mutate({ userId: u.userId, body: { status: u.status === "Active" ? "Disabled" : "Active" } })}
                        className="px-2 py-1 text-[11px] rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                      >
                        {u.status === "Active" ? "Disable" : "Enable"}
                      </button>
                    </div>
                  </div>
                  {u.role === "Developer" && (
                    <div className="text-[11px] text-slate-600 flex flex-wrap gap-2 pt-1 border-t border-slate-100">
                      <span><strong>Apps:</strong> {u.assignedAppIds.length ? u.assignedAppIds.join(", ") : "None"}</span>
                      <span><strong>Access Policies:</strong> {u.assignedAccessPolicyIds.join(", ") || "None"}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: SENTINEL ACCESS POLICIES */}
      {tab === "policies" && (
        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-5 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Create Sentinel Access Policy</h3>
            <p className="text-xs text-slate-500">Reusable Resource × Action policy assigned to one or more Developers (explicit Deny overrides Allow).</p>
            <div className="grid grid-cols-2 gap-2.5">
              <input value={pId} onChange={(e) => setPId(e.target.value)} placeholder="Policy ID (e.g. tenant-ops)" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
              <input value={pName} onChange={(e) => setPName(e.target.value)} placeholder="Display Name" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
            </div>
            <input value={pDesc} onChange={(e) => setPDesc(e.target.value)} placeholder="Description (optional)" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />

            {pStmts.map((stmt, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="inline-flex rounded border border-slate-200 overflow-hidden">
                    {(["Allow", "Deny"] as const).map((eff) => (
                      <button
                        key={eff}
                        type="button"
                        onClick={() => setPStmts(pStmts.map((s, i) => (i === idx ? { ...s, effect: eff } : s)))}
                        className={`px-2 py-0.5 text-[11px] font-bold ${stmt.effect === eff ? (eff === "Allow" ? "bg-emerald-600 text-white" : "bg-rose-600 text-white") : "bg-white text-slate-600"}`}
                      >
                        {eff}
                      </button>
                    ))}
                  </div>
                  {pStmts.length > 1 && (
                    <button type="button" onClick={() => setPStmts(pStmts.filter((_, i) => i !== idx))} className="text-slate-400 hover:text-rose-600"><Trash2 className="w-3.5 h-3.5" /></button>
                  )}
                </div>
                <div className="flex flex-wrap gap-1">
                  {RESOURCES.map((r) => (
                    <button
                      key={r}
                      type="button"
                      onClick={() => setPStmts(pStmts.map((s, i) => i === idx ? { ...s, resources: s.resources.includes(r) ? s.resources.filter((x) => x !== r) : [...s.resources, r] } : s))}
                      className={`px-2 py-0.5 rounded text-[11px] font-mono border ${stmt.resources.includes(r) ? "bg-indigo-600 text-white border-indigo-600" : "bg-white text-slate-600 border-slate-300"}`}
                    >{r}</button>
                  ))}
                </div>
                <div className="flex flex-wrap gap-1">
                  {ACTIONS.map((a) => (
                    <button
                      key={a}
                      type="button"
                      onClick={() => setPStmts(pStmts.map((s, i) => i === idx ? { ...s, actions: s.actions.includes(a) ? s.actions.filter((x) => x !== a) : [...s.actions, a] } : s))}
                      className={`px-2 py-0.5 rounded text-[11px] font-mono border ${stmt.actions.includes(a) ? "bg-slate-900 text-white border-slate-900" : "bg-white text-slate-600 border-slate-300"}`}
                    >{a}</button>
                  ))}
                </div>
              </div>
            ))}
            <button type="button" onClick={() => setPStmts([...pStmts, { effect: "Deny", resources: ["keys"], actions: ["*"] }])} className="text-xs font-semibold text-indigo-600">+ Add Statement</button>
            {savePolicyMut.isError && <div className="text-xs text-rose-600">{(savePolicyMut.error as Error).message}</div>}
            <button type="button" disabled={!pId.trim() || !pName.trim() || savePolicyMut.isPending} onClick={() => savePolicyMut.mutate()} className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold">
              Save Sentinel Access Policy
            </button>
          </div>

          <div className="col-span-7 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Managed Sentinel Access Policies</h3>
            {accessPolicies.map((p) => (
              <div key={p.accessPolicyId} className="p-3.5 rounded-xl border border-slate-200 space-y-2">
                <div className="flex items-start justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-sm text-slate-900">{p.displayName}</span>
                      <span className="font-mono text-[11px] text-slate-500">{p.accessPolicyId}</span>
                      {p.isSystemDefault && <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-indigo-100 text-indigo-800">DEFAULT</span>}
                      <span className="text-[11px] text-slate-500">{p.assignedDeveloperCount} developer(s)</span>
                    </div>
                    {p.description && <p className="text-xs text-slate-500 mt-0.5">{p.description}</p>}
                  </div>
                  {!p.isSystemDefault && (
                    <button onClick={() => deletePolicyMut.mutate(p.accessPolicyId)} className="text-rose-600 hover:bg-rose-50 p-1.5 rounded"><Trash2 className="w-3.5 h-3.5" /></button>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {p.policy.statements.map((s, idx) => (
                    <span key={idx} className={`px-2 py-0.5 rounded text-[11px] font-mono ${s.effect === "Deny" ? "bg-rose-50 text-rose-800 border border-rose-200" : "bg-slate-100 text-slate-700 border border-slate-200"}`}>
                      <strong>{s.effect.toUpperCase()}</strong> [{s.resources.join(", ")}] → [{s.actions.join(", ")}]
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: FEDERATED OIDC SSO */}
      {tab === "oidc" && (
        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-5 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Onboard Federated OIDC / OAuth Provider</h3>
            <p className="text-xs text-slate-500">
              Users authenticate via Okta, Azure B2C, Entra ID, or AWS Cognito while authorization stays controlled by Sentinel Access Policies.
            </p>
            <div className="grid grid-cols-2 gap-2.5">
              <input value={oId} onChange={(e) => setOId(e.target.value)} placeholder="Provider ID (e.g. okta-corp)" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
              <select value={oType} onChange={(e) => setOType(e.target.value)} className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white">
                <option value="Okta">Okta</option>
                <option value="AzureB2C">Azure AD B2C</option>
                <option value="EntraId">Microsoft Entra ID</option>
                <option value="AwsCognito">AWS Cognito</option>
                <option value="Auth0">Auth0</option>
                <option value="GenericOidc">Generic OIDC</option>
              </select>
            </div>
            <input value={oName} onChange={(e) => setOName(e.target.value)} placeholder="Button Label (e.g. Continue with Okta)" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
            <input value={oIssuer} onChange={(e) => setOIssuer(e.target.value)} placeholder="OIDC Issuer URL (e.g. https://acme.okta.com/oauth2/default)" className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
            <div className="grid grid-cols-2 gap-2.5">
              <input value={oClientId} onChange={(e) => setOClientId(e.target.value)} placeholder="OAuth Client ID" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
              <input type="password" value={oClientSecret} onChange={(e) => setOClientSecret(e.target.value)} placeholder="Client Secret (optional PKCE)" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input type="checkbox" checked={oAutoProv} onChange={(e) => setOAutoProv(e.target.checked)} />
              Auto-provision (JIT) new federated users as Developers on first sign-in
            </label>
            {oAutoProv && (
              <div className="space-y-2 p-3 rounded-lg bg-slate-50 border border-slate-200">
                <div className="text-[11px] font-semibold text-slate-600">Default Apps for Federated Developers</div>
                <div className="flex flex-wrap gap-1">
                  {apps.map((a) => (
                    <button key={a.appId} type="button" onClick={() => toggleArr(oDefaultApps, a.appId, setODefaultApps)} className={`px-2 py-0.5 rounded text-[11px] font-mono border ${oDefaultApps.includes(a.appId) ? "bg-indigo-600 text-white border-indigo-600" : "bg-white text-slate-600 border-slate-300"}`}>{a.appId}</button>
                  ))}
                </div>
                <div className="text-[11px] font-semibold text-slate-600">Default Sentinel Access Policies</div>
                <div className="flex flex-wrap gap-1">
                  {accessPolicies.map((p) => (
                    <button key={p.accessPolicyId} type="button" onClick={() => toggleArr(oDefaultPols, p.accessPolicyId, setODefaultPols)} className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${oDefaultPols.includes(p.accessPolicyId) ? "bg-emerald-600 text-white border-emerald-600" : "bg-white text-slate-600 border-slate-300"}`}>{p.displayName}</button>
                  ))}
                </div>
              </div>
            )}
            <button type="button" disabled={!oId.trim() || !oIssuer.trim() || !oClientId.trim() || saveOidcMut.isPending} onClick={() => saveOidcMut.mutate()} className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold">
              Save OIDC Identity Provider
            </button>
          </div>

          <div className="col-span-7 bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Configured Identity Providers</h3>
            {oidcProviders.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 border border-dashed border-slate-300 rounded-xl">
                No federated OIDC providers configured yet. Add Okta, Azure B2C, Entra ID, or AWS Cognito on the left.
              </div>
            ) : (
              oidcProviders.map((p) => (
                <div key={p.providerId} className="p-3.5 rounded-xl border border-slate-200 flex items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-sm text-slate-900">{p.displayName}</span>
                      <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-indigo-100 text-indigo-800">{p.providerType}</span>
                      {p.autoProvisionUsers && <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-emerald-100 text-emerald-800">JIT ON</span>}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">Issuer: {p.issuerUrl} · Client: {p.clientId}</div>
                    <div className="text-[11px] text-slate-500">Callback URL: <code>{window.location.origin}/api/v1/auth/oidc/{p.providerId}/callback</code></div>
                  </div>
                  <button onClick={() => deleteOidcMut.mutate(p.providerId)} className="text-rose-600 hover:bg-rose-50 p-1.5 rounded"><Trash2 className="w-4 h-4" /></button>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};
