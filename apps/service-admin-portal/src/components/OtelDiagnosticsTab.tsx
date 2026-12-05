import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Radio,
  RefreshCw,
  Search,
  AlertCircle,
  CheckCircle2,
  Clock,
  Cpu,
  Layers,
  X,
  BookOpen,
  ExternalLink,
  AlertTriangle
} from "lucide-react";
import { OtelDiagnosticsResponseDto, OtelSpanDto } from "../types";

interface Props {
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

export const OtelDiagnosticsTab: React.FC<Props> = ({ apiFetch }) => {
  const [service, setService] = useState("All");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("All");
  const [minDuration, setMinDuration] = useState("");
  const [selectedSpan, setSelectedSpan] = useState<OtelSpanDto | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const params = new URLSearchParams();
  if (service !== "All") params.set("service", service);
  if (search.trim()) params.set("search", search.trim());
  if (status !== "All") params.set("status", status);
  if (minDuration && Number(minDuration) > 0) params.set("minDurationMs", minDuration);
  params.set("limit", "200");

  const { data, isFetching, refetch } = useQuery<OtelDiagnosticsResponseDto>({
    queryKey: ["service-otel", service, search, status, minDuration],
    queryFn: () => apiFetch(`/api/v1/admin/telemetry/otel?${params.toString()}`),
    refetchInterval: autoRefresh ? 5000 : false
  });

  const metrics = data?.metrics;
  const spans = data?.spans ?? [];
  const maxDuration = Math.max(...spans.map((s) => s.durationMs), 1);

  if (data && !data.enabled) {
    return (
      <div className="p-6 flex-1 overflow-y-auto flex items-center justify-center">
        <div className="max-w-xl w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-5">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
              <Radio className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-base font-bold text-white">OpenTelemetry &amp; Jaeger Tracing Is Not Enabled</h1>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Distributed traces and spans are not stored in-memory or in the application database. To enable
                OpenTelemetry export to Jaeger and view live traces here, enable OpenTelemetry via environment variables
                and provide your Jaeger endpoints.
              </p>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2 text-xs font-mono">
            <div className="text-[10px] uppercase tracking-wider text-slate-500 font-sans font-semibold">
              Required Environment Variables
            </div>
            <div className="text-cyan-300">OpenTelemetry__Enabled=true</div>
            <div className="text-slate-200">OpenTelemetry__OtlpEndpoint=http://jaeger:4317</div>
            <div className="text-slate-200">OpenTelemetry__JaegerQueryUrl=http://jaeger:16686</div>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-800">
            <span className="text-xs text-slate-400">
              See the administrator documentation for Kubernetes/Helm and Docker Compose setup instructions.
            </span>
            <a
              href={data.docsPath || "/docs/administrators/operations/ops-opentelemetry-jaeger"}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shrink-0 transition"
            >
              <BookOpen className="w-3.5 h-3.5" />
              OpenTelemetry Docs
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 space-y-5 flex-1 overflow-y-auto">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <Radio className="w-5 h-5 text-cyan-400" />
            OpenTelemetry Live Diagnostics &amp; Trace Explorer
          </h1>
          <p className="text-xs text-slate-400">
            Distributed spans, latency percentiles (p50/p95/p99), GC/ThreadPool telemetry, and OTLP exporter diagnostics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg cursor-pointer">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="accent-cyan-500"
            />
            Live (5s)
          </label>
          <button
            onClick={() => refetch()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-semibold text-slate-200 hover:bg-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} /> Refresh
          </button>
        </div>
      </div>

      {/* Resource & Jaeger Banner */}
      {data && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono font-semibold border border-cyan-500/30">
              {data.serviceName} v{data.serviceVersion}
            </span>
            <span className="text-slate-400">
              OTLP: <span className="font-mono text-slate-200">{data.otlpEndpoint || "—"}</span>
            </span>
            <span className="text-slate-400">
              Jaeger Query: <span className="font-mono text-emerald-300">{data.jaegerQueryUrl}</span>
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(data.resourceAttributes).slice(0, 4).map(([k, v]) => (
              <span key={k} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300">
                {k}={v}
              </span>
            ))}
          </div>
        </div>
      )}

      {data?.jaegerError && (
        <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-3.5 flex items-center gap-2.5 text-xs text-amber-200">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>{data.jaegerError}</span>
        </div>
      )}

      {/* OTel Metrics Cards */}
      {metrics && (
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400">Jaeger Spans</div>
            <div className="text-xl font-bold text-white mt-1 font-mono">{metrics.totalCapturedSpans}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">Last 1h lookback</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400">Error Rate</div>
            <div className={`text-xl font-bold mt-1 font-mono ${metrics.errorSpanCount > 0 ? "text-rose-400" : "text-emerald-400"}`}>
              {metrics.errorRatePercent.toFixed(1)}%
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{metrics.errorSpanCount} error spans</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400 flex items-center gap-1">
              <Clock className="w-3 h-3 text-cyan-400" /> p50 Latency
            </div>
            <div className="text-xl font-bold text-cyan-300 mt-1 font-mono">{metrics.p50DurationMs.toFixed(1)} ms</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400">p95 / p99</div>
            <div className="text-lg font-bold text-amber-300 mt-1 font-mono">
              {metrics.p95DurationMs.toFixed(1)} / {metrics.p99DurationMs.toFixed(1)} ms
            </div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400 flex items-center gap-1">
              <Cpu className="w-3 h-3 text-indigo-400" /> GC Heap / RSS
            </div>
            <div className="text-lg font-bold text-white mt-1 font-mono">
              {metrics.gcHeapMb} / {metrics.workingSetMb} MB
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">
              Gen0/1/2: {metrics.gen0Collections}/{metrics.gen1Collections}/{metrics.gen2Collections}
            </div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[10px] uppercase font-semibold text-slate-400 flex items-center gap-1">
              <Layers className="w-3 h-3 text-emerald-400" /> ThreadPool
            </div>
            <div className="text-xl font-bold text-white mt-1 font-mono">{metrics.threadPoolThreads}</div>
            <div className="text-[10px] text-slate-500 mt-0.5">Active worker threads</div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 flex flex-wrap items-center gap-3">
        <select
          value={service}
          onChange={(e) => setService(e.target.value)}
          className="bg-slate-950 border border-slate-700 text-slate-200 rounded-md px-2.5 py-1.5 text-xs font-medium"
        >
          <option value="All">All Sentinel Services ({data?.availableServices?.length ?? 0})</option>
          {(data?.availableServices ?? []).map((svc) => (
            <option key={svc} value={svc}>
              {svc}
            </option>
          ))}
        </select>
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by TraceId, operation, route, source, or tag..."
            className="w-full bg-slate-950 border border-slate-700 text-slate-100 rounded-md pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="bg-slate-950 border border-slate-700 text-slate-200 rounded-md px-2.5 py-1.5 text-xs font-medium"
        >
          <option value="All">All Statuses</option>
          <option value="Ok">Ok</option>
          <option value="Error">Error</option>
        </select>
        <input
          type="number"
          min="0"
          step="1"
          value={minDuration}
          onChange={(e) => setMinDuration(e.target.value)}
          placeholder="Min ms (e.g. 10)"
          className="w-36 bg-slate-950 border border-slate-700 text-slate-100 rounded-md px-2.5 py-1.5 text-xs"
        />
      </div>

      {/* Main Span Waterfall + Attribute Inspector Split */}
      <div className="grid grid-cols-12 gap-4">
        <div className={`${selectedSpan ? "col-span-8" : "col-span-12"} bg-slate-900 border border-slate-800 rounded-xl overflow-hidden`}>
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Start (UTC)</th>
                <th className="px-3 py-2.5">Trace ID</th>
                <th className="px-3 py-2.5">Operation / Span</th>
                <th className="px-3 py-2.5">Source</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5 w-44">Duration Waterfall</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {spans.map((sp) => {
                const pct = Math.max(4, Math.min(100, (sp.durationMs / maxDuration) * 100));
                const active = selectedSpan?.spanId === sp.spanId;
                return (
                  <tr
                    key={`${sp.traceId}-${sp.spanId}`}
                    onClick={() => setSelectedSpan(sp)}
                    className={`cursor-pointer ${active ? "bg-cyan-500/10" : "hover:bg-slate-800/50"}`}
                  >
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(sp.startTimeUtc).toLocaleTimeString()}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSearch(sp.traceId);
                        }}
                        title="Filter by this Trace ID"
                        className="hover:underline"
                      >
                        {sp.traceId.slice(0, 12)}…
                      </button>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-100 truncate max-w-[260px]" title={sp.operationName}>
                      {sp.operationName}
                    </td>
                    <td className="px-3 py-2 text-[11px] text-slate-400 whitespace-nowrap">{sp.sourceName}</td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      {sp.status === "Error" ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 text-[10px] font-bold">
                          <AlertCircle className="w-3 h-3" /> Error
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 text-[10px] font-bold">
                          <CheckCircle2 className="w-3 h-3" /> Ok
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <div className="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${sp.status === "Error" ? "bg-rose-500" : "bg-cyan-400"}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <span className="font-mono text-[10px] text-slate-300 w-14 text-right">
                          {sp.durationMs.toFixed(1)} ms
                        </span>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {spans.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    No OpenTelemetry spans captured matching current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {selectedSpan && (
          <div className="col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 self-start">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[10px] uppercase tracking-wider font-bold text-cyan-400">Span Inspector</div>
                <h3 className="text-xs font-bold text-white font-mono break-all mt-0.5">{selectedSpan.operationName}</h3>
              </div>
              <button onClick={() => setSelectedSpan(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px]">
              <div className="bg-slate-950 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500 uppercase">Trace ID</div>
                <div className="font-mono text-cyan-300 break-all">{selectedSpan.traceId}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500 uppercase">Span ID</div>
                <div className="font-mono text-slate-200 break-all">{selectedSpan.spanId}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500 uppercase">Kind / Source</div>
                <div className="font-mono text-slate-200">{selectedSpan.kind} · {selectedSpan.sourceName}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500 uppercase">Duration</div>
                <div className="font-mono text-emerald-300">{selectedSpan.durationMs.toFixed(3)} ms</div>
              </div>
            </div>

            <div>
              <div className="text-[10px] uppercase tracking-wider font-bold text-slate-400 mb-1.5">
                Span Attributes ({Object.keys(selectedSpan.tags).length})
              </div>
              <div className="space-y-1 max-h-80 overflow-y-auto">
                {Object.entries(selectedSpan.tags).map(([k, v]) => (
                  <div key={k} className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-[11px] font-mono">
                    <span className="text-indigo-300">{k}</span>
                    <span className="text-slate-500"> = </span>
                    <span className="text-slate-200 break-all">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
