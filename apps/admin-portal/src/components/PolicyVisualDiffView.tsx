import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  GitCompare,
  MinusCircle,
  Pencil,
  PlusCircle,
  ShieldBan,
  ShieldCheck
} from "lucide-react";
import {
  diffCedarPolicies,
  ParsedCedarPolicy,
  PolicyDiffEntry
} from "../utils/cedarVisualParser";

interface Props {
  baseVersion: number;
  targetVersion: number;
  basePolicies: ParsedCedarPolicy[];
  targetPolicies: ParsedCedarPolicy[];
}

export const PolicyVisualDiffView: React.FC<Props> = ({
  baseVersion,
  targetVersion,
  basePolicies,
  targetPolicies
}) => {
  const [showUnchanged, setShowUnchanged] = useState(false);

  const diff = useMemo(
    () => diffCedarPolicies(basePolicies, targetPolicies),
    [basePolicies, targetPolicies]
  );

  const visibleEntries = useMemo(
    () =>
      showUnchanged
        ? diff.entries
        : diff.entries.filter((e) => e.status !== "unchanged"),
    [diff.entries, showUnchanged]
  );

  const hasSecurityWarnings =
    diff.removedForbidGuardrails.length > 0 || diff.addedWildcardPermits.length > 0;

  return (
    <div className="flex flex-col h-full bg-slate-50/60">
      {/* Header Summary Bar */}
      <div className="px-4 py-3 bg-white border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-bold text-slate-900">
            <GitCompare className="w-4 h-4 text-indigo-600" />
            Visual Rule Diff: v{baseVersion} (Active) → v{targetVersion}
          </span>
          <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 font-semibold text-[11px]">
            +{diff.addedCount} Added
          </span>
          <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-900 font-semibold text-[11px]">
            ~{diff.modifiedCount} Modified
          </span>
          <span className="px-2 py-0.5 rounded-full bg-rose-100 text-rose-800 font-semibold text-[11px]">
            -{diff.removedCount} Removed
          </span>
          <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 font-semibold text-[11px]">
            {diff.unchangedCount} Unchanged
          </span>
        </div>

        <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 font-medium cursor-pointer">
          <input
            type="checkbox"
            checked={showUnchanged}
            onChange={(e) => setShowUnchanged(e.target.checked)}
          />
          Show unchanged rules
        </label>
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-3">
        {/* High-Risk Governance Warnings */}
        {hasSecurityWarnings && (
          <div className="p-3 rounded-xl bg-rose-50 border border-rose-300 text-xs text-rose-900 space-y-1">
            <div className="font-bold flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
              High-Risk Policy Change Detected (4-Eyes Review Attention)
            </div>
            {diff.removedForbidGuardrails.length > 0 && (
              <div>
                Removed <code>forbid</code> guardrail(s):{" "}
                <strong className="font-mono">
                  {diff.removedForbidGuardrails.join(", ")}
                </strong>
              </div>
            )}
            {diff.addedWildcardPermits.length > 0 && (
              <div>
                Added unconditional wildcard <code>permit</code> rule(s):{" "}
                <strong className="font-mono">
                  {diff.addedWildcardPermits.join(", ")}
                </strong>
              </div>
            )}
          </div>
        )}

        {visibleEntries.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 bg-white border border-dashed border-slate-300 rounded-xl">
            No policy rule differences between v{baseVersion} and v{targetVersion}.
          </div>
        ) : (
          visibleEntries.map((entry) => <DiffCard key={entry.id} entry={entry} />)
        )}
      </div>
    </div>
  );
};

const DiffCard: React.FC<{ entry: PolicyDiffEntry }> = ({ entry }) => {
  const pol = entry.after ?? entry.before!;
  const isForbid = pol.effect === "forbid";

  const statusMeta = {
    added: {
      label: "ADDED",
      border: "border-emerald-300",
      headerBg: "bg-emerald-50/70",
      badge: "bg-emerald-600 text-white",
      Icon: PlusCircle
    },
    removed: {
      label: "REMOVED",
      border: "border-rose-300",
      headerBg: "bg-rose-50/70",
      badge: "bg-rose-600 text-white",
      Icon: MinusCircle
    },
    modified: {
      label: "MODIFIED",
      border: "border-amber-300",
      headerBg: "bg-amber-50/70",
      badge: "bg-amber-600 text-white",
      Icon: Pencil
    },
    unchanged: {
      label: "UNCHANGED",
      border: "border-slate-200",
      headerBg: "bg-slate-50",
      badge: "bg-slate-200 text-slate-700",
      Icon: ShieldCheck
    }
  }[entry.status];

  const StatusIcon = statusMeta.Icon;

  return (
    <div
      className={`rounded-xl bg-white border shadow-xs overflow-hidden ${statusMeta.border} ${
        entry.status === "unchanged" ? "opacity-65" : ""
      }`}
    >
      <div
        className={`px-4 py-2.5 border-b border-slate-100 flex items-center justify-between gap-2 ${statusMeta.headerBg}`}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold ${statusMeta.badge}`}
          >
            <StatusIcon className="w-3 h-3" /> {statusMeta.label}
          </span>
          <span
            className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold ${
              isForbid ? "bg-rose-100 text-rose-800" : "bg-emerald-100 text-emerald-800"
            }`}
          >
            {isForbid ? <ShieldBan className="w-2.5 h-2.5" /> : <ShieldCheck className="w-2.5 h-2.5" />}
            {pol.effect.toUpperCase()}
          </span>
          <span className="font-mono font-bold text-xs text-slate-900 truncate">
            {entry.id}
          </span>
        </div>
      </div>

      {entry.status === "modified" ? (
        <div className="p-3.5 space-y-2 text-xs">
          {entry.changes.map((ch) => (
            <div
              key={ch.field}
              className="flex flex-wrap items-center gap-2 p-2 rounded-lg bg-slate-50 border border-slate-200"
            >
              <span className="px-1.5 py-0.5 rounded bg-slate-200 text-slate-700 font-bold text-[10px] uppercase min-w-[76px] text-center">
                {ch.field}
              </span>
              <code className="px-2 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-800 font-mono text-[11px] line-through">
                {ch.before}
              </code>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <code className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-900 font-mono text-[11px] font-semibold">
                {ch.after}
              </code>
            </div>
          ))}
        </div>
      ) : (
        <div className="p-3.5 grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
          <div className="p-2 rounded-lg bg-slate-50 border border-slate-100">
            <div className="text-[10px] font-bold uppercase text-slate-400">Who</div>
            <div className="font-mono font-semibold text-indigo-800">{pol.principalLabel}</div>
          </div>
          <div className="p-2 rounded-lg bg-slate-50 border border-slate-100">
            <div className="text-[10px] font-bold uppercase text-slate-400">Action(s)</div>
            <div className="font-mono font-semibold text-slate-800">
              {pol.actions.length === 0 ? "Any Action (*)" : pol.actions.join(", ")}
            </div>
          </div>
          <div className="p-2 rounded-lg bg-slate-50 border border-slate-100">
            <div className="text-[10px] font-bold uppercase text-slate-400">Resource</div>
            <div className="font-mono font-semibold text-emerald-800">{pol.resourceLabel}</div>
          </div>
          {pol.conditions.length > 0 && (
            <div className="md:col-span-3 p-2 rounded-lg bg-amber-50/70 border border-amber-200 font-mono text-[11px] text-amber-950">
              {pol.conditions.map((c) => `${c.kind} { ${c.clauses.join(" && ")} }`).join(" ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
