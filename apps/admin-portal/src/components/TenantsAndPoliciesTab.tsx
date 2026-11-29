import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, FileCode2, Plus, RefreshCw, ShieldAlert } from "lucide-react";
import { AppPolicySummaryDto, AppTenantSummaryDto } from "../cedar";

interface Props {
  appId: string;
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

export const TenantsAndPoliciesTab: React.FC<Props> = ({ appId, apiFetch }) => {
  const queryClient = useQueryClient();

  const [newPolicyId, setNewPolicyId] = useState("");
  const [newPolicyName, setNewPolicyName] = useState("");
  const [newPolicyDesc, setNewPolicyDesc] = useState("");

  const [newTenantId, setNewTenantId] = useState("");
  const [newTenantName, setNewTenantName] = useState("");
  const [newTenantPolicy, setNewTenantPolicy] = useState("default");

  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const { data: policies = [], isFetching: loadingPolicies } = useQuery<AppPolicySummaryDto[]>({
    queryKey: ["policies", appId],
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/policies`)
  });

  const { data: tenants = [], isFetching: loadingTenants } = useQuery<AppTenantSummaryDto[]>({
    queryKey: ["tenants", appId],
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/tenants`)
  });

  const createPolicyMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/policies`, {
        method: "POST",
        body: JSON.stringify({
          policyId: newPolicyId.trim(),
          displayName: newPolicyName.trim() || newPolicyId.trim(),
          description: newPolicyDesc.trim() || null
        })
      }),
    onSuccess: () => {
      setErrorMsg(null);
      setNewPolicyId("");
      setNewPolicyName("");
      setNewPolicyDesc("");
      queryClient.invalidateQueries({ queryKey: ["policies", appId] });
    },
    onError: (e: Error) => setErrorMsg(e.message)
  });

  const registerTenantMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/tenants`, {
        method: "POST",
        body: JSON.stringify({
          tenantId: newTenantId.trim(),
          displayName: newTenantName.trim() || newTenantId.trim(),
          assignedPolicyId: newTenantPolicy
        })
      }),
    onSuccess: () => {
      setErrorMsg(null);
      setNewTenantId("");
      setNewTenantName("");
      queryClient.invalidateQueries({ queryKey: ["tenants", appId] });
      queryClient.invalidateQueries({ queryKey: ["policies", appId] });
    },
    onError: (e: Error) => setErrorMsg(e.message)
  });

  const assignPolicyMutation = useMutation({
    mutationFn: ({ tenantId, assignedPolicyId, status }: { tenantId: string; assignedPolicyId: string; status: string }) =>
      apiFetch(`/api/v1/apps/${appId}/tenants/${tenantId}/policy`, {
        method: "PUT",
        body: JSON.stringify({ assignedPolicyId, status })
      }),
    onSuccess: () => {
      setErrorMsg(null);
      queryClient.invalidateQueries({ queryKey: ["tenants", appId] });
      queryClient.invalidateQueries({ queryKey: ["policies", appId] });
    },
    onError: (e: Error) => setErrorMsg(e.message)
  });

  return (
    <div className="flex-1 p-6 space-y-6 overflow-y-auto bg-slate-50/40">
      <div className="flex items-start justify-between gap-4 bg-indigo-50/70 border border-indigo-200 rounded-xl p-4">
        <div className="text-xs text-indigo-950 space-y-1">
          <div className="font-bold flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-indigo-600" />
            N:1 Policy Assignment &amp; Fail-Closed Sub-Tenancy
          </div>
          <p className="text-indigo-900/80">
            Multiple app tenants can share the same Policy Profile (compiled once in Cedar RAM). Unregistered or suspended{" "}
            <code className="font-mono bg-white/80 px-1 rounded">tenantId</code> requests are <strong>denied (fail-closed)</strong>.
            Roles &amp; entities stored at the app level (<code className="font-mono bg-white/80 px-1 rounded">_app</code>) remain visible across all tenants.
          </p>
        </div>
        <button
          onClick={() => {
            queryClient.invalidateQueries({ queryKey: ["policies", appId] });
            queryClient.invalidateQueries({ queryKey: ["tenants", appId] });
          }}
          className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-semibold text-slate-700 hover:bg-slate-100"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingPolicies || loadingTenants ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {errorMsg && (
        <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-800 font-medium">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-12 gap-6">
        {/* Left: Named Policy Profiles */}
        <section className="col-span-5 bg-white border border-slate-200 rounded-xl p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 flex items-center gap-1.5">
              <FileCode2 className="w-4 h-4 text-indigo-600" /> Policy Profiles ({policies.length})
            </h3>
          </div>

          <div className="space-y-2.5">
            {policies.map((p) => (
              <div key={p.policyId} className="p-3 rounded-lg border border-slate-200 bg-slate-50/50 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono text-xs font-bold text-slate-900 truncate">{p.policyId}</span>
                    {p.isDefault && (
                      <span className="px-1.5 py-0.5 text-[10px] font-bold rounded bg-indigo-100 text-indigo-800">
                        DEFAULT
                      </span>
                    )}
                  </div>
                  <span className="px-2 py-0.5 text-[11px] font-mono font-semibold rounded-full bg-emerald-100 text-emerald-800">
                    v{p.activeVersion} active
                  </span>
                </div>
                <div className="text-xs font-medium text-slate-700">{p.displayName}</div>
                {p.description && <p className="text-[11px] text-slate-500">{p.description}</p>}
                <div className="flex items-center justify-between text-[11px] text-slate-500 pt-1">
                  <span>{p.totalVersions} version(s)</span>
                  <span className="font-semibold text-indigo-700">
                    {p.assignedTenantCount} tenant(s) assigned
                  </span>
                </div>
              </div>
            ))}
          </div>

          <div className="pt-3 border-t border-slate-200 space-y-2">
            <div className="text-xs font-semibold text-slate-700">Create Policy Profile</div>
            <input
              value={newPolicyId}
              onChange={(e) => setNewPolicyId(e.target.value)}
              placeholder="policyId (e.g. eu-gdpr-strict)"
              className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg font-mono"
            />
            <input
              value={newPolicyName}
              onChange={(e) => setNewPolicyName(e.target.value)}
              placeholder="Display name"
              className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg"
            />
            <input
              value={newPolicyDesc}
              onChange={(e) => setNewPolicyDesc(e.target.value)}
              placeholder="Description (optional)"
              className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg"
            />
            <button
              disabled={!newPolicyId.trim() || createPolicyMutation.isPending}
              onClick={() => createPolicyMutation.mutate()}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-semibold"
            >
              <Plus className="w-3.5 h-3.5" /> Add Policy Profile
            </button>
          </div>
        </section>

        {/* Right: App Sub-Tenants & N:1 Policy Assignment */}
        <section className="col-span-7 bg-white border border-slate-200 rounded-xl p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 flex items-center gap-1.5">
              <Building2 className="w-4 h-4 text-emerald-600" /> Application Tenants ({tenants.length})
            </h3>
          </div>

          {tenants.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 border border-dashed border-slate-300 rounded-lg">
              No sub-tenants registered yet. Requests without <code className="font-mono">tenantId</code> evaluate against the app&apos;s{" "}
              <code className="font-mono">default</code> policy.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] uppercase text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="py-2 pr-3">Tenant</th>
                    <th className="py-2 px-3">Assigned Policy (N:1)</th>
                    <th className="py-2 px-3">Effective Ver</th>
                    <th className="py-2 pl-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {tenants.map((t) => (
                    <tr key={t.tenantId}>
                      <td className="py-2.5 pr-3">
                        <div className="font-semibold text-slate-900">{t.displayName}</div>
                        <div className="font-mono text-[11px] text-slate-500">{t.tenantId}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <select
                          value={t.assignedPolicyId}
                          onChange={(e) =>
                            assignPolicyMutation.mutate({
                              tenantId: t.tenantId,
                              assignedPolicyId: e.target.value,
                              status: t.status
                            })
                          }
                          className="px-2 py-1 text-xs font-mono border border-slate-300 rounded-md bg-white"
                        >
                          {policies.map((p) => (
                            <option key={p.policyId} value={p.policyId}>
                              {p.policyId} (v{p.activeVersion})
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700">
                        v{t.effectivePolicyVersion}
                      </td>
                      <td className="py-2.5 pl-3">
                        <button
                          onClick={() =>
                            assignPolicyMutation.mutate({
                              tenantId: t.tenantId,
                              assignedPolicyId: t.assignedPolicyId,
                              status: t.status === "Active" ? "Suspended" : "Active"
                            })
                          }
                          className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                            t.status === "Active"
                              ? "bg-emerald-100 text-emerald-800 hover:bg-emerald-200"
                              : "bg-rose-100 text-rose-800 hover:bg-rose-200"
                          }`}
                        >
                          {t.status}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="pt-3 border-t border-slate-200 grid grid-cols-12 gap-2 items-end">
            <div className="col-span-4">
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Tenant ID</label>
              <input
                value={newTenantId}
                onChange={(e) => setNewTenantId(e.target.value)}
                placeholder="tenant_contoso"
                className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg font-mono"
              />
            </div>
            <div className="col-span-3">
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Display Name</label>
              <input
                value={newTenantName}
                onChange={(e) => setNewTenantName(e.target.value)}
                placeholder="Contoso Ltd"
                className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg"
              />
            </div>
            <div className="col-span-3">
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Assign Policy</label>
              <select
                value={newTenantPolicy}
                onChange={(e) => setNewTenantPolicy(e.target.value)}
                className="w-full px-2 py-1.5 text-xs font-mono border border-slate-300 rounded-lg bg-white"
              >
                {policies.map((p) => (
                  <option key={p.policyId} value={p.policyId}>
                    {p.policyId}
                  </option>
                ))}
              </select>
            </div>
            <div className="col-span-2">
              <button
                disabled={!newTenantId.trim() || registerTenantMutation.isPending}
                onClick={() => registerTenantMutation.mutate()}
                className="w-full inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold"
              >
                <Plus className="w-3.5 h-3.5" /> Add
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
