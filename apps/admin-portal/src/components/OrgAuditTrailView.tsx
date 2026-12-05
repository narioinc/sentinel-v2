import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw, Search, ShieldAlert, ShieldCheck, FileDiff, KeyRound } from "lucide-react";
import { AppSummaryDto, AuditTrailResponseDto } from "../cedar";

interface Props {
  orgName: string;
  apps: AppSummaryDto[];
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

export const OrgAuditTrailView: React.FC<Props> = ({ orgName, apps, apiFetch }) => {
  const [appId, setAppId] = useState<string>("");
  const [category, setCategory] = useState<string>("All");
  const [outcome, setOutcome] = useState<string>("All");
  const [search, setSearch] = useState<string>("");

  const queryParams = new URLSearchParams();
  if (appId) queryParams.set("appId", appId);
  if (category !== "All") queryParams.set("category", category);
  if (outcome !== "All") queryParams.set("outcome", outcome);
  if (search.trim()) queryParams.set("search", search.trim());
  queryParams.set("limit", "250");

  const { data, isFetching, refetch } = useQuery<AuditTrailResponseDto>({
    queryKey: ["org-audit-trail", orgName, appId, category, outcome, search],
    queryFn: () => apiFetch(`/api/v1/org/audit-trail?${queryParams.toString()}`),
    refetchInterval: 10000
  });

  const summary = data?.summary;
  const events = data?.events ?? [];

  return (
    <div className="p-6 space-y-5 flex-1 overflow-y-auto bg-slate-50">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-slate-900">{orgName} Audit Trail</h1>
          <p className="text-xs text-slate-500">
            Immutable audit log of policy changes, evaluations, and role grants for entities and applications owned by {orgName}.
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-semibold hover:bg-slate-100"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* KPI Summary Cards */}
      {summary && (
        <div className="grid grid-cols-5 gap-3">
          <div className="bg-white border border-slate-200 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Total Events</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{summary.totalEvents}</div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Policy Changes</div>
            <div className="text-2xl font-bold text-indigo-700 mt-1">{summary.policyChangeCount}</div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-slate-500 uppercase">Evaluations</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{summary.policyEvaluationCount}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              Avg {summary.avgEvaluationDurationMs.toFixed(2)} ms
            </div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-emerald-700 uppercase">Allowed Checks</div>
            <div className="text-2xl font-bold text-emerald-700 mt-1">{summary.allowedEvaluations}</div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-3.5">
            <div className="text-[11px] font-semibold text-rose-700 uppercase">Denied Checks</div>
            <div className="text-2xl font-bold text-rose-700 mt-1">{summary.deniedEvaluations}</div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="bg-white border border-slate-200 rounded-xl p-3.5 flex flex-wrap items-center gap-3">
        <select
          value={appId}
          onChange={(e) => setAppId(e.target.value)}
          className="border border-slate-300 rounded-md px-2.5 py-1.5 text-xs font-medium"
        >
          <option value="">All {orgName} Applications ({apps.length})</option>
          {apps.map((a) => (
            <option key={a.appId} value={a.appId}>
              {a.displayName} ({a.appId})
            </option>
          ))}
        </select>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="border border-slate-300 rounded-md px-2.5 py-1.5 text-xs font-medium"
        >
          <option value="All">All Categories</option>
          <option value="PolicyChange">Policy Changes (Publish / Rollback)</option>
          <option value="PolicyEvaluation">Policy Evaluations (/can, /permissions, /explain)</option>
          <option value="RoleGrant">Role &amp; Temporary JIT Grants</option>
        </select>

        <select
          value={outcome}
          onChange={(e) => setOutcome(e.target.value)}
          className="border border-slate-300 rounded-md px-2.5 py-1.5 text-xs font-medium"
        >
          <option value="All">All Outcomes</option>
          <option value="Allow">Allow</option>
          <option value="Deny">Deny</option>
          <option value="Success">Success</option>
        </select>

        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search principal, actor, resource, or @id policy..."
            className="w-full border border-slate-300 rounded-md pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
      </div>

      {/* Audit Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-4 py-2.5">Timestamp (UTC)</th>
              <th className="px-4 py-2.5">Application</th>
              <th className="px-4 py-2.5">Category</th>
              <th className="px-4 py-2.5">Actor / Principal</th>
              <th className="px-4 py-2.5">Details &amp; Determining Policies</th>
              <th className="px-4 py-2.5">Outcome</th>
              <th className="px-4 py-2.5 text-right">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {events.map((ev) => (
              <tr key={ev.eventId} className="hover:bg-slate-50/80">
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                  {new Date(ev.timestampUtc).toLocaleString()}
                </td>
                <td className="px-4 py-2.5 font-mono font-semibold text-indigo-700 whitespace-nowrap">
                  {ev.appId}
                  {ev.policyVersion != null && (
                    <span className="ml-1.5 text-[10px] text-slate-500">v{ev.policyVersion}</span>
                  )}
                </td>
                <td className="px-4 py-2.5 whitespace-nowrap">
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-medium text-[11px]">
                    {ev.category === "PolicyChange" && <FileDiff className="w-3 h-3 text-indigo-600" />}
                    {ev.category === "RoleGrant" && <KeyRound className="w-3 h-3 text-amber-600" />}
                    {ev.category === "PolicyEvaluation" &&
                      (ev.outcome === "Allow" ? (
                        <ShieldCheck className="w-3 h-3 text-emerald-600" />
                      ) : (
                        <ShieldAlert className="w-3 h-3 text-rose-600" />
                      ))}
                    {ev.category}
                  </span>
                </td>
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-800">{ev.actorOrPrincipal}</td>
                <td className="px-4 py-2.5 text-slate-700">
                  <div>{ev.summary}</div>
                  {ev.determiningPolicies.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-1">
                      {ev.determiningPolicies.map((p) => (
                        <span key={p} className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px]">
                          @{p}
                        </span>
                      ))}
                    </div>
                  )}
                </td>
                <td className="px-4 py-2.5 whitespace-nowrap">
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                      ev.outcome === "Allow" || ev.outcome === "Success"
                        ? "bg-emerald-100 text-emerald-800"
                        : ev.outcome === "Deny"
                        ? "bg-rose-100 text-rose-800"
                        : "bg-amber-100 text-amber-800"
                    }`}
                  >
                    {ev.outcome}
                  </span>
                </td>
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 text-right whitespace-nowrap">
                  {ev.durationMs != null ? `${ev.durationMs.toFixed(2)} ms` : "—"}
                </td>
              </tr>
            ))}
            {events.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                  {apps.length === 0
                    ? `No audit events for ${orgName} yet. Register an application to start recording entity audit logs.`
                    : `No audit events in ${orgName} match the current filter criteria.`}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
