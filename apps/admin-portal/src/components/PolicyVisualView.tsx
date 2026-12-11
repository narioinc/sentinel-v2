import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  Code2,
  Filter,
  Grid3X3,
  LayoutList,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles
} from "lucide-react";
import {
  AccessMatrixCell,
  buildAccessMatrix,
  ParsedCedarPolicy,
  ParsedCedarSchema
} from "../utils/cedarVisualParser";

interface Props {
  policies: ParsedCedarPolicy[];
  schema: ParsedCedarSchema;
  onJumpToLine?: (line: number) => void;
}

export const PolicyVisualView: React.FC<Props> = ({ policies, schema, onJumpToLine }) => {
  const [mode, setMode] = useState<"cards" | "matrix">("cards");
  const [effectFilter, setEffectFilter] = useState<"all" | "permit" | "forbid" | "conditional">("all");
  const [search, setSearch] = useState("");
  const [selectedCell, setSelectedCell] = useState<{
    principal: string;
    action: string;
    cell: AccessMatrixCell;
  } | null>(null);

  const stats = useMemo(() => {
    const permits = policies.filter((p) => p.effect === "permit").length;
    const forbids = policies.filter((p) => p.effect === "forbid").length;
    const conditional = policies.filter((p) => p.conditions.length > 0).length;
    return { permits, forbids, conditional };
  }, [policies]);

  const filteredPolicies = useMemo(() => {
    const q = search.trim().toLowerCase();
    return policies.filter((p) => {
      if (effectFilter === "permit" && p.effect !== "permit") return false;
      if (effectFilter === "forbid" && p.effect !== "forbid") return false;
      if (effectFilter === "conditional" && p.conditions.length === 0) return false;
      if (!q) return true;
      return (
        p.id.toLowerCase().includes(q) ||
        p.principalLabel.toLowerCase().includes(q) ||
        p.resourceLabel.toLowerCase().includes(q) ||
        p.actions.some((a) => a.toLowerCase().includes(q)) ||
        p.conditions.some((c) => c.raw.toLowerCase().includes(q))
      );
    });
  }, [policies, effectFilter, search]);

  const matrix = useMemo(() => buildAccessMatrix(schema, policies), [schema, policies]);

  if (policies.length === 0) {
    return (
      <div className="p-8 text-center text-xs text-slate-500">
        No Cedar policy statements found in this version yet.
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full bg-slate-50/60">
      {/* Toolbar: Sub-view switch + stats + filters */}
      <div className="px-4 py-3 bg-white border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5">
            <button
              onClick={() => setMode("cards")}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition ${
                mode === "cards"
                  ? "bg-white text-indigo-700 shadow-xs"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              <LayoutList className="w-3.5 h-3.5" /> Policy Cards ({policies.length})
            </button>
            <button
              onClick={() => setMode("matrix")}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition ${
                mode === "matrix"
                  ? "bg-white text-indigo-700 shadow-xs"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              <Grid3X3 className="w-3.5 h-3.5" /> Access Matrix
            </button>
          </div>

          <div className="hidden sm:flex items-center gap-1.5 text-[11px] font-semibold">
            <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800">
              {stats.permits} Permit
            </span>
            <span className="px-2 py-0.5 rounded-full bg-rose-100 text-rose-800">
              {stats.forbids} Forbid
            </span>
            <span className="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800">
              {stats.conditional} Conditional
            </span>
          </div>
        </div>

        {mode === "cards" && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by @id, role, action..."
                className="pl-8 pr-2.5 py-1 text-xs border border-slate-200 rounded-md bg-white w-48 focus:outline-none focus:border-indigo-400"
              />
            </div>
            <div className="inline-flex items-center gap-1 text-[11px]">
              <Filter className="w-3 h-3 text-slate-400" />
              {(["all", "permit", "forbid", "conditional"] as const).map((f) => (
                <button
                  key={f}
                  onClick={() => setEffectFilter(f)}
                  className={`px-2 py-0.5 rounded font-semibold capitalize ${
                    effectFilter === f
                      ? "bg-slate-900 text-white"
                      : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Body */}
      <div className="flex-1 overflow-auto p-4">
        {mode === "cards" ? (
          <div className="space-y-3">
            {filteredPolicies.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500 border border-dashed border-slate-300 rounded-xl bg-white">
                No policies match your current filter.
              </div>
            ) : (
              filteredPolicies.map((pol) => {
                const isForbid = pol.effect === "forbid";
                return (
                  <div
                    key={`${pol.id}-${pol.index}`}
                    className={`rounded-xl bg-white border shadow-xs overflow-hidden ${
                      isForbid ? "border-rose-200" : "border-slate-200"
                    }`}
                  >
                    {/* Card Header */}
                    <div
                      className={`px-4 py-2.5 border-b flex items-center justify-between gap-2 ${
                        isForbid
                          ? "bg-rose-50/70 border-rose-100"
                          : "bg-emerald-50/50 border-slate-100"
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {isForbid ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-rose-600 text-white">
                            <ShieldBan className="w-3 h-3" /> FORBID
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-emerald-600 text-white">
                            <ShieldCheck className="w-3 h-3" /> PERMIT
                          </span>
                        )}
                        <span className="font-mono font-bold text-xs text-slate-900 truncate">
                          {pol.id}
                        </span>
                        {pol.conditions.length > 0 && (
                          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px] font-semibold">
                            <Sparkles className="w-2.5 h-2.5" /> ABAC / Conditional
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <span className="text-[11px] font-mono text-slate-400">
                          L{pol.startLine}–L{pol.endLine}
                        </span>
                        {onJumpToLine && (
                          <button
                            onClick={() => onJumpToLine(pol.startLine)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-200 bg-white hover:bg-slate-100 text-[11px] font-semibold text-slate-700"
                          >
                            <Code2 className="w-3 h-3 text-indigo-600" /> View in Code
                          </button>
                        )}
                      </div>
                    </div>

                    {/* Card Body: WHO / ACTION / RESOURCE */}
                    <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                        <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-1">
                          Who (Principal)
                        </div>
                        <div className="font-mono font-semibold text-indigo-800 break-words">
                          {pol.principalLabel}
                        </div>
                      </div>

                      <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                        <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-1">
                          Action(s)
                        </div>
                        {pol.actions.length === 0 ? (
                          <span className="inline-block px-2 py-0.5 rounded bg-indigo-100 text-indigo-800 font-mono text-[11px] font-semibold">
                            Any Action (*)
                          </span>
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {pol.actions.map((act) => (
                              <span
                                key={act}
                                className="px-1.5 py-0.5 rounded bg-white border border-slate-200 font-mono text-[11px] font-semibold text-slate-800"
                              >
                                {act}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100">
                        <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-1">
                          On What (Resource)
                        </div>
                        <div className="font-mono font-semibold text-emerald-800 break-words">
                          {pol.resourceLabel}
                        </div>
                      </div>
                    </div>

                    {/* Conditions */}
                    {pol.conditions.length > 0 && (
                      <div className="px-4 pb-3.5 space-y-1.5">
                        {pol.conditions.map((cond, idx) => (
                          <div
                            key={idx}
                            className="flex flex-wrap items-center gap-1.5 p-2 rounded-lg bg-amber-50/70 border border-amber-200/80 text-xs"
                          >
                            <span className="px-1.5 py-0.5 rounded bg-amber-200/80 text-amber-950 font-mono font-bold text-[10px] uppercase">
                              {cond.kind}
                            </span>
                            {cond.clauses.map((cl, cIdx) => (
                              <React.Fragment key={cIdx}>
                                {cIdx > 0 && (
                                  <span className="text-[10px] font-bold text-amber-700">AND</span>
                                )}
                                <code className="px-2 py-0.5 rounded bg-white border border-amber-200 font-mono text-[11px] text-slate-800">
                                  {cl}
                                </code>
                              </React.Fragment>
                            ))}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        ) : (
          /* Access Matrix View */
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600 bg-white border border-slate-200 rounded-lg px-3 py-2">
              <div className="flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 inline-block" /> PERMIT
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-amber-400 inline-block" /> PERMIT* (Conditional)
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-violet-500 inline-block" /> PERMIT + FORBID* Guardrail
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-rose-600 inline-block" /> FORBID (Explicit Deny)
                </span>
              </div>
              <span className="text-slate-400">Click any cell to inspect contributing rules</span>
            </div>

            {matrix.columns.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500 bg-white border border-dashed border-slate-300 rounded-xl">
                No actions declared in the schema or policies to build a matrix.
              </div>
            ) : (
              <div className="overflow-x-auto bg-white border border-slate-200 rounded-xl shadow-xs">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200">
                      <th className="py-2.5 px-3 font-bold text-slate-700 sticky left-0 bg-slate-50 z-10 min-w-[180px] border-r border-slate-200">
                        Principal / Role
                      </th>
                      {matrix.columns.map((col) => (
                        <th key={col.actionName} className="py-2 px-3 text-center min-w-[110px]">
                          <div className="font-mono font-bold text-slate-900">{col.actionName}</div>
                          {col.resources.length > 0 && (
                            <div className="text-[10px] font-normal text-slate-400 truncate max-w-[130px] mx-auto">
                              {col.resources.join(", ")}
                            </div>
                          )}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {matrix.rows.map((row) => (
                      <tr key={row.principalKey} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-3 font-mono font-semibold text-slate-800 sticky left-0 bg-white border-r border-slate-200">
                          {row.principalLabel}
                          {row.isWildcard && (
                            <span className="ml-1.5 text-[10px] font-sans font-normal text-slate-400">
                              (global)
                            </span>
                          )}
                        </td>
                        {matrix.columns.map((col) => {
                          const cell = row.cells[col.actionName];
                          const isSelected =
                            selectedCell?.principal === row.principalLabel &&
                            selectedCell?.action === col.actionName;
                          return (
                            <td key={col.actionName} className="p-1.5 text-center">
                              <button
                                onClick={() =>
                                  setSelectedCell(
                                    cell.status === "none"
                                      ? null
                                      : { principal: row.principalLabel, action: col.actionName, cell }
                                  )
                                }
                                disabled={cell.status === "none"}
                                className={`w-full py-1.5 px-2 rounded-md text-[10px] font-bold transition ${
                                  isSelected ? "ring-2 ring-indigo-600" : ""
                                } ${
                                  cell.status === "permit"
                                    ? "bg-emerald-100 text-emerald-800 hover:bg-emerald-200"
                                    : cell.status === "permit-conditional"
                                      ? "bg-amber-100 text-amber-900 hover:bg-amber-200"
                                      : cell.status === "permit-with-forbid"
                                        ? "bg-violet-100 text-violet-900 hover:bg-violet-200"
                                        : cell.status === "forbid"
                                          ? "bg-rose-600 text-white hover:bg-rose-700"
                                          : cell.status === "forbid-conditional"
                                            ? "bg-rose-100 text-rose-800 hover:bg-rose-200"
                                            : "bg-slate-50 text-slate-300 cursor-default"
                                }`}
                              >
                                {cell.status === "permit" && "PERMIT"}
                                {cell.status === "permit-conditional" && "PERMIT*"}
                                {cell.status === "permit-with-forbid" && "PERMIT + FORBID*"}
                                {cell.status === "forbid" && "FORBID"}
                                {cell.status === "forbid-conditional" && "FORBID*"}
                                {cell.status === "none" && "—"}
                              </button>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Selected Matrix Cell Detail Drawer */}
            {selectedCell && (
              <div className="bg-white border border-indigo-200 rounded-xl p-4 space-y-3 shadow-xs">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-bold text-slate-900 flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-indigo-600" />
                    <span>
                      <code className="font-mono text-indigo-700">{selectedCell.principal}</code> →{" "}
                      <code className="font-mono text-slate-900">Action::&quot;{selectedCell.action}&quot;</code>
                    </span>
                  </div>
                  <button
                    onClick={() => setSelectedCell(null)}
                    className="text-[11px] font-semibold text-slate-500 hover:text-slate-800"
                  >
                    Close
                  </button>
                </div>

                <div className="space-y-2">
                  {[...selectedCell.cell.forbids, ...selectedCell.cell.permits].map((pol) => (
                    <div
                      key={`${pol.id}-${pol.index}`}
                      className={`p-2.5 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
                        pol.effect === "forbid"
                          ? "bg-rose-50/70 border-rose-200"
                          : "bg-emerald-50/50 border-emerald-200"
                      }`}
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                              pol.effect === "forbid"
                                ? "bg-rose-600 text-white"
                                : "bg-emerald-600 text-white"
                            }`}
                          >
                            {pol.effect}
                          </span>
                          <span className="font-mono font-bold text-slate-900">{pol.id}</span>
                          <span className="text-[11px] text-slate-500">
                            on <code className="font-mono">{pol.resourceLabel}</code>
                          </span>
                        </div>
                        {pol.conditions.length > 0 && (
                          <div className="text-[11px] font-mono text-amber-900 flex items-center gap-1">
                            <AlertTriangle className="w-3 h-3 text-amber-600 shrink-0" />
                            {pol.conditions.map((c) => `${c.kind} { ${c.clauses.join(" && ")} }`).join(" ")}
                          </div>
                        )}
                      </div>

                      {onJumpToLine && (
                        <button
                          onClick={() => onJumpToLine(pol.startLine)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-white border border-slate-200 hover:bg-slate-100 text-[11px] font-semibold text-slate-700"
                        >
                          <Code2 className="w-3 h-3 text-indigo-600" /> L{pol.startLine}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
