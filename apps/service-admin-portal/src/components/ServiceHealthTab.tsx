import React from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  MinusCircle,
  RefreshCw,
  Server,
  Cpu,
  Layers
} from "lucide-react";
import { SystemHealthDashboardDto } from "../types";

interface Props {
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

export const ServiceHealthTab: React.FC<Props> = ({ apiFetch }) => {
  const { data, isFetching, refetch } = useQuery<SystemHealthDashboardDto>({
    queryKey: ["service-health"],
    queryFn: () => apiFetch("/api/v1/admin/health/components"),
    refetchInterval: 10000
  });

  const badge = (status: string) => {
    switch (status) {
      case "Healthy":
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px] font-bold">
            <CheckCircle2 className="w-3.5 h-3.5" /> Healthy
          </span>
        );
      case "Degraded":
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[11px] font-bold">
            <AlertTriangle className="w-3.5 h-3.5" /> Degraded
          </span>
        );
      case "Disabled":
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-700/60 text-slate-300 border border-slate-600 text-[11px] font-bold">
            <MinusCircle className="w-3.5 h-3.5" /> Disabled
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[11px] font-bold">
            <XCircle className="w-3.5 h-3.5" /> {status}
          </span>
        );
    }
  };

  return (
    <div className="p-6 space-y-5 flex-1 overflow-y-auto">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Activity className="w-5 h-5 text-emerald-400" />
            Sentinel Cluster Service Health
          </h1>
          <p className="text-xs text-slate-400">
            Real-time infrastructure diagnostics across Cedar PDP engine, PostgreSQL, Redis, Kafka, AI authoring, and runtime pipelines.
          </p>
        </div>
        <button
          onClick={() => refetch()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-semibold text-slate-200 hover:bg-slate-700"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {data && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-[11px] uppercase font-semibold text-slate-400">Overall Status</div>
              <div className="mt-2">{badge(data.overallStatus)}</div>
              <div className="text-[11px] text-slate-400 mt-2">
                Role: <span className="font-mono text-slate-200">{data.serverRole}</span>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-[11px] uppercase font-semibold text-slate-400 flex items-center gap-1">
                <Server className="w-3.5 h-3.5 text-indigo-400" /> Runtime &amp; Cedar
              </div>
              <div className="text-sm font-bold text-white mt-1.5 font-mono">{data.cedarLanguageVersion}</div>
              <div className="text-[11px] text-slate-400 mt-1 truncate">{data.runtimeVersion}</div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-[11px] uppercase font-semibold text-slate-400 flex items-center gap-1">
                <Cpu className="w-3.5 h-3.5 text-emerald-400" /> Memory &amp; Uptime
              </div>
              <div className="text-xl font-bold text-white mt-1 font-mono">{data.workingSetMb.toFixed(1)} MB</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Uptime: {Math.floor(data.uptimeSeconds / 60)}m {Math.floor(data.uptimeSeconds % 60)}s
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-[11px] uppercase font-semibold text-slate-400 flex items-center gap-1">
                <Layers className="w-3.5 h-3.5 text-amber-400" /> Cluster Footprint
              </div>
              <div className="text-xl font-bold text-white mt-1 font-mono">
                {data.registeredAppsCount} Apps · {data.compiledBundlesCount} Bundles
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Checked {new Date(data.checkedAtUtc).toLocaleTimeString()}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {data.components.map((comp) => (
              <div key={comp.name} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider font-bold text-indigo-400">{comp.category}</div>
                    <h3 className="text-sm font-bold text-white">{comp.name}</h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-mono text-slate-400">{comp.latencyMs.toFixed(2)} ms</span>
                    {badge(comp.status)}
                  </div>
                </div>

                <p className="text-xs text-slate-300">{comp.summary}</p>

                {Object.keys(comp.metadata).length > 0 && (
                  <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800">
                    {Object.entries(comp.metadata).map(([k, v]) => (
                      <div key={k} className="bg-slate-950/70 border border-slate-800 rounded px-2.5 py-1.5">
                        <div className="text-[10px] text-slate-500 uppercase">{k}</div>
                        <div className="text-[11px] font-mono text-slate-200 truncate" title={v}>
                          {v}
                        </div>
                      </div>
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
