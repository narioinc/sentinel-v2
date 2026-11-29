import React from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, RefreshCw, CheckCircle2, AlertTriangle, XCircle, MinusCircle, Server } from "lucide-react";
import { SystemHealthDashboardDto } from "../cedar";

interface Props {
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

export const SystemHealthDashboardView: React.FC<Props> = ({ apiFetch }) => {
  const { data, isFetching, refetch } = useQuery<SystemHealthDashboardDto>({
    queryKey: ["system-health-dashboard"],
    queryFn: () => apiFetch("/api/v1/admin/health/components"),
    refetchInterval: 10000
  });

  const statusBadge = (status: string) => {
    switch (status) {
      case "Healthy":
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-100 text-emerald-800">
            <CheckCircle2 className="w-3.5 h-3.5" /> Healthy
          </span>
        );
      case "Degraded":
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-amber-100 text-amber-800">
            <AlertTriangle className="w-3.5 h-3.5" /> Degraded
          </span>
        );
      case "Disabled":
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-slate-200 text-slate-700">
            <MinusCircle className="w-3.5 h-3.5" /> Optional / Disabled
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-rose-100 text-rose-800">
            <XCircle className="w-3.5 h-3.5" /> Unhealthy
          </span>
        );
    }
  };

  return (
    <div className="p-6 space-y-6 flex-1 overflow-y-auto bg-slate-50">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-slate-900 flex items-center gap-2">
            <Activity className="w-5 h-5 text-emerald-600" /> System & Component Health Dashboard
          </h1>
          <p className="text-xs text-slate-500">
            Real-time health probes across the Cedar Rust FFI Engine, Persistence Store, Redis L2 Cache, Kafka Stream, AI Authoring, and Audit Pipeline.
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-semibold hover:bg-slate-100"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} /> Re-Probe Now
        </button>
      </div>

      {data && (
        <>
          {/* Runtime Telemetry Strip */}
          <div className="grid grid-cols-5 gap-3">
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Overall Status</div>
              <div className="mt-2">{statusBadge(data.overallStatus)}</div>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Runtime & Cedar</div>
              <div className="text-xs font-mono font-bold text-slate-900 mt-1.5">{data.runtimeVersion}</div>
              <div className="text-[11px] font-mono text-indigo-700 mt-0.5">Cedar {data.cedarLanguageVersion}</div>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Server Role & Uptime</div>
              <div className="text-sm font-bold text-slate-900 mt-1">{data.serverRole}</div>
              <div className="text-[11px] text-slate-500 mt-0.5">{Math.floor(data.uptimeSeconds)}s uptime</div>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Memory Working Set</div>
              <div className="text-xl font-bold text-slate-900 mt-1">{data.workingSetMb.toFixed(1)} MB</div>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Warm Policy Bundles</div>
              <div className="text-xl font-bold text-indigo-700 mt-1">
                {data.compiledBundlesCount} <span className="text-xs font-normal text-slate-500">({data.registeredAppsCount} apps)</span>
              </div>
            </div>
          </div>

          {/* Component Cards Grid */}
          <div className="grid grid-cols-2 gap-4">
            {data.components.map((comp) => (
              <div key={comp.name} className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-2xs">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <Server className="w-4 h-4 text-slate-400" />
                      <h3 className="text-sm font-bold text-slate-900">{comp.name}</h3>
                    </div>
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {comp.category}
                    </span>
                  </div>
                  <div className="text-right">
                    {statusBadge(comp.status)}
                    {comp.latencyMs > 0 && (
                      <div className="text-[11px] font-mono text-slate-500 mt-1">
                        Probe: {comp.latencyMs.toFixed(2)} ms
                      </div>
                    )}
                  </div>
                </div>

                <p className="text-xs text-slate-600 leading-relaxed">{comp.summary}</p>

                {Object.keys(comp.metadata).length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-2 border-t border-slate-100">
                    {Object.entries(comp.metadata).map(([k, v]) => (
                      <span key={k} className="px-2 py-0.5 rounded bg-slate-100 text-[11px] font-mono text-slate-700">
                        {k}: <strong>{v}</strong>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
};
