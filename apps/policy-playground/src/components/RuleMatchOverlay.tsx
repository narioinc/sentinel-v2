import React, { useMemo } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  XCircle
} from "lucide-react";
import { DecisionTreeNodeDto, PlaygroundEvaluateResponse } from "../cedar";

export interface PlaygroundParsedPolicy {
  index: number;
  id: string;
  effect: "permit" | "forbid";
  principalLabel: string;
  actions: string[];
  resourceLabel: string;
  conditions: { kind: "when" | "unless"; clauses: string[] }[];
}

export type RuleMatchState =
  | "matched-permit"
  | "blocking-forbid"
  | "overridden-permit"
  | "non-matching";

export interface EvaluatedPolicyCard {
  policy: PlaygroundParsedPolicy;
  matchState: RuleMatchState;
  detail?: string;
}

function findMatching(text: string, openIdx: number, openChar: string, closeChar: string): number {
  let depth = 0;
  let inStr = false;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevel(text: string, sep: string): string[] {
  const out: string[] = [];
  let cur = "";
  let p = 0;
  let b = 0;
  let k = 0;
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      cur += ch;
      if (ch === "\\" && i + 1 < text.length) {
        cur += text[++i];
        continue;
      }
      if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      cur += ch;
      continue;
    }
    if (ch === "(") p++;
    else if (ch === ")") p = Math.max(0, p - 1);
    else if (ch === "{") b++;
    else if (ch === "}") b = Math.max(0, b - 1);
    else if (ch === "[") k++;
    else if (ch === "]") k = Math.max(0, k - 1);

    if (p === 0 && b === 0 && k === 0 && text.slice(i, i + sep.length) === sep) {
      out.push(cur.trim());
      cur = "";
      i += sep.length - 1;
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function stripComments(input: string): string {
  return input
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ");
}

function compactScope(raw: string, kw: "principal" | "resource"): string {
  const s = raw.trim().replace(/\s+/g, " ");
  if (s === kw) return kw === "principal" ? "Any Principal" : "Any Resource";
  return s
    .replace(new RegExp(`^${kw}\\s+`), "")
    .replace(/\b[A-Za-z0-9_]+::([A-Za-z0-9_]+::"[^"]+")/g, "$1")
    .replace(/\b[A-Za-z0-9_]+::([A-Za-z0-9_]+)\b/g, "$1");
}

export function parsePlaygroundPolicies(source: string): PlaygroundParsedPolicy[] {
  const cleaned = stripComments(source || "");
  const out: PlaygroundParsedPolicy[] = [];
  let i = 0;
  let idx = 0;

  while (i < cleaned.length) {
    while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
    if (i >= cleaned.length) break;

    let id: string | undefined;
    while (cleaned[i] === "@") {
      const m = cleaned.slice(i).match(/^@([A-Za-z0-9_]+)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)/);
      if (!m) break;
      if (m[1] === "id") id = m[2];
      i += m[0].length;
      while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
    }

    const eff = cleaned.slice(i).match(/^(permit|forbid)\s*\(/);
    if (!eff) {
      const next = cleaned.indexOf(";", i);
      if (next === -1) break;
      i = next + 1;
      continue;
    }

    const effect = eff[1] as "permit" | "forbid";
    const openP = i + eff[0].length - 1;
    const closeP = findMatching(cleaned, openP, "(", ")");
    if (closeP === -1) break;

    const parts = splitTopLevel(cleaned.slice(openP + 1, closeP), ",");
    const principalLabel = compactScope(parts[0] || "principal", "principal");
    const actionRaw = (parts[1] || "action").trim();
    const actions =
      actionRaw === "action"
        ? []
        : Array.from(new Set([...actionRaw.matchAll(/Action::"([^"]+)"/g)].map((m) => m[1])));
    const resourceLabel = compactScope(parts[2] || "resource", "resource");

    i = closeP + 1;
    const conditions: { kind: "when" | "unless"; clauses: string[] }[] = [];
    while (i < cleaned.length) {
      while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
      if (cleaned[i] === ";") {
        i++;
        break;
      }
      const cm = cleaned.slice(i).match(/^(when|unless)\s*\{/);
      if (cm) {
        const openB = i + cm[0].length - 1;
        const closeB = findMatching(cleaned, openB, "{", "}");
        if (closeB === -1) {
          i = cleaned.length;
          break;
        }
        const rawCond = cleaned.slice(openB + 1, closeB).trim();
        conditions.push({
          kind: cm[1] as "when" | "unless",
          clauses: splitTopLevel(rawCond, "&&")
            .map((c) => c.replace(/\s+/g, " ").trim())
            .filter(Boolean)
        });
        i = closeB + 1;
        continue;
      }
      const next = cleaned.indexOf(";", i);
      if (next === -1) break;
      i = next + 1;
      break;
    }

    idx++;
    out.push({
      index: idx,
      id: id || `policy${idx - 1}`,
      effect,
      principalLabel,
      actions,
      resourceLabel,
      conditions
    });
  }
  return out;
}

function collectPolicyNodes(
  node: DecisionTreeNodeDto | undefined,
  map: Map<string, DecisionTreeNodeDto>
) {
  if (!node) return;
  if (node.policyId) {
    map.set(node.policyId, node);
  }
  for (const child of node.children ?? []) {
    collectPolicyNodes(child, map);
  }
}

export function computeRuleMatchCards(
  policiesText: string,
  result: PlaygroundEvaluateResponse
): EvaluatedPolicyCard[] {
  const parsed = parsePlaygroundPolicies(policiesText);
  const determiningSet = new Set(result.determiningPolicies ?? []);
  const treeMap = new Map<string, DecisionTreeNodeDto>();
  collectPolicyNodes(result.decisionTree, treeMap);

  const cards: EvaluatedPolicyCard[] = parsed.map((policy) => {
    const node = treeMap.get(policy.id);
    const isDetermining = determiningSet.has(policy.id);
    const matched = isDetermining || node?.evaluatedResult === true;

    let matchState: RuleMatchState = "non-matching";
    if (matched) {
      if (policy.effect === "forbid") {
        matchState = "blocking-forbid";
      } else if (result.allowed) {
        matchState = "matched-permit";
      } else {
        matchState = "overridden-permit";
      }
    }

    return { policy, matchState, detail: node?.detail };
  });

  const order: Record<RuleMatchState, number> = {
    "blocking-forbid": 0,
    "matched-permit": 1,
    "overridden-permit": 2,
    "non-matching": 3
  };
  cards.sort((a, b) => order[a.matchState] - order[b.matchState]);
  return cards;
}

interface Props {
  policiesText: string;
  result: PlaygroundEvaluateResponse;
}

export const RuleMatchOverlay: React.FC<Props> = ({ policiesText, result }) => {
  const cards = useMemo(
    () => computeRuleMatchCards(policiesText, result),
    [policiesText, result]
  );

  const counts = useMemo(
    () => ({
      blockingForbids: cards.filter((c) => c.matchState === "blocking-forbid").length,
      matchedPermits: cards.filter((c) => c.matchState === "matched-permit").length,
      overriddenPermits: cards.filter((c) => c.matchState === "overridden-permit").length,
      nonMatching: cards.filter((c) => c.matchState === "non-matching").length
    }),
    [cards]
  );

  return (
    <div className="h-full overflow-y-auto p-4 space-y-3 bg-slate-50">
      {/* Verdict Banner */}
      <div
        className={`p-3 rounded-xl border text-xs space-y-1.5 ${
          result.allowed
            ? "bg-emerald-50 border-emerald-300 text-emerald-950"
            : "bg-rose-50 border-rose-300 text-rose-950"
        }`}
      >
        <div className="flex items-center justify-between gap-2 font-bold">
          <span className="inline-flex items-center gap-1.5">
            {result.allowed ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            ) : (
              <XCircle className="w-4 h-4 text-rose-600" />
            )}
            {result.allowed ? "REQUEST ALLOWED" : "REQUEST DENIED"} · {result.resolutionOutcome}
          </span>
          <span className="font-mono text-[11px] opacity-75">
            {result.evaluationDurationMs} ms
          </span>
        </div>
        {result.summary && <p className="text-[11px] opacity-90">{result.summary}</p>}
        <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[10px] font-bold">
          {counts.blockingForbids > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-rose-600 text-white">
              {counts.blockingForbids} Blocking Forbid
            </span>
          )}
          {counts.matchedPermits > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-emerald-600 text-white">
              {counts.matchedPermits} Matching Permit
            </span>
          )}
          {counts.overriddenPermits > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-amber-500 text-white">
              {counts.overriddenPermits} Overridden Permit
            </span>
          )}
          <span className="px-2 py-0.5 rounded-full bg-slate-200 text-slate-700">
            {counts.nonMatching} Non-Matching
          </span>
        </div>
      </div>

      {/* Evaluated Rule Cards */}
      {cards.length === 0 ? (
        <div className="p-6 text-center text-xs text-slate-500 bg-white border border-dashed border-slate-300 rounded-xl">
          No Cedar policy statements found in the editor.
        </div>
      ) : (
        <div className="space-y-2.5">
          {cards.map(({ policy, matchState, detail }) => {
            const style = {
              "matched-permit": {
                card: "border-emerald-500 ring-2 ring-emerald-200 bg-white",
                header: "bg-emerald-50 border-emerald-200",
                statusBadge: "bg-emerald-600 text-white",
                statusLabel: "MATCHED PERMIT — ALLOWED"
              },
              "blocking-forbid": {
                card: "border-rose-500 ring-2 ring-rose-200 bg-white",
                header: "bg-rose-50 border-rose-200",
                statusBadge: "bg-rose-600 text-white",
                statusLabel: "BLOCKED BY FORBID — DENIED"
              },
              "overridden-permit": {
                card: "border-amber-400 bg-white",
                header: "bg-amber-50/80 border-amber-200",
                statusBadge: "bg-amber-500 text-white",
                statusLabel: "MATCHED (OVERRIDDEN BY FORBID)"
              },
              "non-matching": {
                card: "border-slate-200 bg-white opacity-50 hover:opacity-85 transition",
                header: "bg-slate-50 border-slate-100",
                statusBadge: "bg-slate-200 text-slate-600",
                statusLabel: "DID NOT MATCH"
              }
            }[matchState];

            return (
              <div
                key={`${policy.id}-${policy.index}`}
                data-match-state={matchState}
                className={`rounded-xl border overflow-hidden shadow-xs ${style.card}`}
              >
                <div
                  className={`px-3 py-2 border-b flex flex-wrap items-center justify-between gap-2 ${style.header}`}
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    {policy.effect === "forbid" ? (
                      <ShieldBan className="w-3.5 h-3.5 text-rose-600 shrink-0" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                    )}
                    <span className="font-mono font-bold text-xs text-slate-900 truncate">
                      {policy.id}
                    </span>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${style.statusBadge}`}
                  >
                    {style.statusLabel}
                  </span>
                </div>

                <div className="p-3 space-y-2 text-xs">
                  <div className="grid grid-cols-3 gap-2 text-[11px]">
                    <div>
                      <span className="text-[10px] font-bold uppercase text-slate-400 block">
                        Who
                      </span>
                      <span className="font-mono font-semibold text-indigo-800 break-words">
                        {policy.principalLabel}
                      </span>
                    </div>
                    <div>
                      <span className="text-[10px] font-bold uppercase text-slate-400 block">
                        Action
                      </span>
                      <span className="font-mono font-semibold text-slate-800 break-words">
                        {policy.actions.length === 0 ? "Any (*)" : policy.actions.join(", ")}
                      </span>
                    </div>
                    <div>
                      <span className="text-[10px] font-bold uppercase text-slate-400 block">
                        Resource
                      </span>
                      <span className="font-mono font-semibold text-emerald-800 break-words">
                        {policy.resourceLabel}
                      </span>
                    </div>
                  </div>

                  {policy.conditions.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1 p-1.5 rounded bg-amber-50/70 border border-amber-200/80 text-[11px]">
                      <Sparkles className="w-3 h-3 text-amber-600 shrink-0" />
                      {policy.conditions.map((c, idx) => (
                        <span key={idx} className="font-mono text-amber-950">
                          <strong>{c.kind}</strong> &#123; {c.clauses.join(" && ")} &#125;
                        </span>
                      ))}
                    </div>
                  )}

                  {detail && (
                    <div className="text-[11px] font-mono text-slate-600 flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3 text-slate-400 shrink-0" />
                      {detail}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
