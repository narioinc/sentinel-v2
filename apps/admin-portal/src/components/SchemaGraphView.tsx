import React, { useMemo, useState } from "react";
import {
  Box,
  GitBranch,
  KeyRound,
  Layers,
  RefreshCw,
  Shield,
  Users,
  Zap,
  ZoomIn,
  ZoomOut
} from "lucide-react";
import { ParsedCedarSchema, SchemaAction, SchemaEntity } from "../utils/cedarVisualParser";

interface Props {
  schema: ParsedCedarSchema;
}

interface NodePos {
  entity: SchemaEntity;
  x: number;
  y: number;
  width: number;
  height: number;
  col: number;
}

const CARD_W = 220;
const BASE_H = 74;
const ATTR_ROW_H = 22;
const COL_GAP = 100;
const ROW_GAP = 28;
const PAD_X = 36;
const PAD_Y = 36;

function shortName(n: string): string {
  const idx = n.lastIndexOf("::");
  return idx >= 0 ? n.slice(idx + 2) : n;
}

function roleMeta(role: SchemaEntity["role"]) {
  switch (role) {
    case "principal":
      return {
        label: "Principal",
        border: "border-indigo-300",
        headerBg: "bg-indigo-50",
        badge: "bg-indigo-100 text-indigo-800",
        icon: Users
      };
    case "resource":
      return {
        label: "Resource",
        border: "border-emerald-300",
        headerBg: "bg-emerald-50",
        badge: "bg-emerald-100 text-emerald-800",
        icon: Box
      };
    case "group":
      return {
        label: "Group / Role",
        border: "border-amber-300",
        headerBg: "bg-amber-50",
        badge: "bg-amber-100 text-amber-800",
        icon: Shield
      };
    case "both":
      return {
        label: "Principal & Resource",
        border: "border-violet-300",
        headerBg: "bg-violet-50",
        badge: "bg-violet-100 text-violet-800",
        icon: Layers
      };
    default:
      return {
        label: "Entity",
        border: "border-slate-300",
        headerBg: "bg-slate-50",
        badge: "bg-slate-200 text-slate-700",
        icon: KeyRound
      };
  }
}

export const SchemaGraphView: React.FC<Props> = ({ schema }) => {
  const [selectedAction, setSelectedAction] = useState<string | null>(null);
  const [selectedEntity, setSelectedEntity] = useState<string | null>(null);
  const [zoom, setZoom] = useState<number>(1);

  const activeActionObj: SchemaAction | null = useMemo(
    () => schema.actions.find((a) => a.name === selectedAction) ?? null,
    [schema.actions, selectedAction]
  );

  // Compute deterministic 3-column layout:
  // Col 0: Principals & Both | Col 1: Groups / Roles / Entities | Col 2: Resources
  const layout = useMemo(() => {
    const col0: SchemaEntity[] = [];
    const col1: SchemaEntity[] = [];
    const col2: SchemaEntity[] = [];

    for (const e of schema.entities) {
      if (e.role === "principal" || e.role === "both") col0.push(e);
      else if (e.role === "resource") col2.push(e);
      else col1.push(e);
    }

    const columns = [col0, col1, col2].filter((c) => c.length > 0);
    const nodes: NodePos[] = [];
    const nodeMap = new Map<string, NodePos>();

    let maxH = 260;
    columns.forEach((colEntities, colIdx) => {
      let y = PAD_Y;
      for (const e of colEntities) {
        const visibleAttrs = Math.max(e.attributes.length, 0);
        const hasSelfLoop = e.memberOf.some((m) => shortName(m) === e.name);
        const h = BASE_H + visibleAttrs * ATTR_ROW_H + (hasSelfLoop ? 22 : 0);
        const x = PAD_X + colIdx * (CARD_W + COL_GAP);
        const pos: NodePos = { entity: e, x, y, width: CARD_W, height: h, col: colIdx };
        nodes.push(pos);
        nodeMap.set(e.name, pos);
        y += h + ROW_GAP;
      }
      if (y + PAD_Y > maxH) maxH = y + PAD_Y;
    });

    const totalW = Math.max(
      640,
      PAD_X * 2 + columns.length * CARD_W + Math.max(0, columns.length - 1) * COL_GAP
    );

    // Build memberOf edges (excluding self-loops which are rendered as badges on cards)
    const memberEdges: { from: NodePos; to: NodePos; key: string }[] = [];
    for (const n of nodes) {
      for (const parentRaw of n.entity.memberOf) {
        const parentName = shortName(parentRaw);
        if (parentName === n.entity.name) continue;
        const target = nodeMap.get(parentName);
        if (target) {
          memberEdges.push({ from: n, to: target, key: `${n.entity.name}->${target.entity.name}` });
        }
      }
    }

    return { nodes, nodeMap, memberEdges, width: totalW, height: maxH };
  }, [schema.entities]);

  // Action highlight edges (Principal -> Resource)
  const actionEdges = useMemo(() => {
    if (!activeActionObj) return [];
    const edges: { from: NodePos; to: NodePos; key: string }[] = [];
    for (const pRaw of activeActionObj.principals) {
      const pNode = layout.nodeMap.get(shortName(pRaw));
      if (!pNode) continue;
      for (const rRaw of activeActionObj.resources) {
        const rNode = layout.nodeMap.get(shortName(rRaw));
        if (!rNode) continue;
        edges.push({ from: pNode, to: rNode, key: `act-${pNode.entity.name}->${rNode.entity.name}` });
      }
    }
    return edges;
  }, [activeActionObj, layout.nodeMap]);

  const highlightedEntityNames = useMemo(() => {
    if (activeActionObj) {
      const s = new Set<string>();
      activeActionObj.principals.forEach((p) => s.add(shortName(p)));
      activeActionObj.resources.forEach((r) => s.add(shortName(r)));
      return s;
    }
    if (selectedEntity) {
      const s = new Set<string>([selectedEntity]);
      for (const e of layout.memberEdges) {
        if (e.from.entity.name === selectedEntity) s.add(e.to.entity.name);
        if (e.to.entity.name === selectedEntity) s.add(e.from.entity.name);
      }
      return s;
    }
    return null;
  }, [activeActionObj, selectedEntity, layout.memberEdges]);

  const selectedEntityObj = useMemo(
    () => schema.entities.find((e) => e.name === selectedEntity) ?? null,
    [schema.entities, selectedEntity]
  );

  if (schema.format === "empty" || (schema.entities.length === 0 && schema.actions.length === 0)) {
    return (
      <div className="p-8 text-center text-xs text-slate-500">
        {schema.parseWarning ? (
          <div className="text-rose-600 font-medium">{schema.parseWarning}</div>
        ) : (
          "No entities or actions found in this schema yet."
        )}
      </div>
    );
  }

  function buildEdgePath(from: NodePos, to: NodePos): string {
    const sameCol = from.col === to.col;
    if (sameCol) {
      const x1 = from.x + from.width;
      const y1 = from.y + from.height / 2;
      const x2 = to.x + to.width;
      const y2 = to.y + to.height / 2;
      const cx = x1 + 48;
      return `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
    }
    const goingRight = to.x > from.x;
    const x1 = goingRight ? from.x + from.width : from.x;
    const y1 = from.y + from.height / 2;
    const x2 = goingRight ? to.x : to.x + to.width;
    const y2 = to.y + to.height / 2;
    const midX = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
  }

  return (
    <div className="flex flex-col h-full bg-slate-50/60">
      {/* Top Summary & Action Selector Bar */}
      <div className="px-4 py-3 bg-white border-b border-slate-200 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-bold text-slate-800">
              Namespace: <code className="font-mono text-indigo-700">{schema.namespaces.join(", ")}</code>
            </span>
            <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 font-semibold">
              {schema.entities.length} Entities
            </span>
            <span className="px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700 font-semibold">
              {schema.actions.length} Actions
            </span>
            {schema.commonTypes.length > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-violet-50 text-violet-700 font-semibold">
                {schema.commonTypes.length} Common Types
              </span>
            )}
          </div>

          <div className="flex items-center gap-1">
            <button
              onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.1).toFixed(1)))}
              title="Zoom out"
              className="p-1.5 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-600"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <span className="px-2 text-[11px] font-mono text-slate-600 min-w-[44px] text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              onClick={() => setZoom((z) => Math.min(1.5, +(z + 0.1).toFixed(1)))}
              title="Zoom in"
              className="p-1.5 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-600"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => {
                setZoom(1);
                setSelectedAction(null);
                setSelectedEntity(null);
              }}
              title="Reset view & selection"
              className="p-1.5 rounded border border-slate-200 bg-white hover:bg-slate-100 text-slate-600"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Clickable Action Pills */}
        {schema.actions.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500 mr-1 flex items-center gap-1">
              <Zap className="w-3 h-3 text-indigo-600" /> Trace Action:
            </span>
            {schema.actions.map((act) => {
              const isSelected = selectedAction === act.name;
              return (
                <button
                  key={act.name}
                  onClick={() => {
                    setSelectedEntity(null);
                    setSelectedAction(isSelected ? null : act.name);
                  }}
                  className={`px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold border transition ${
                    isSelected
                      ? "bg-indigo-600 text-white border-indigo-600 shadow-xs"
                      : "bg-slate-50 text-slate-700 border-slate-200 hover:border-indigo-300 hover:bg-indigo-50/50"
                  }`}
                >
                  {act.name}
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Interactive Graph Canvas */}
      <div className="flex-1 overflow-auto p-4 relative">
        <div
          style={{
            width: layout.width * zoom,
            height: layout.height * zoom,
            position: "relative"
          }}
        >
          <div
            style={{
              width: layout.width,
              height: layout.height,
              transform: `scale(${zoom})`,
              transformOrigin: "top left",
              position: "relative"
            }}
          >
            {/* SVG Edges Layer */}
            <svg
              width={layout.width}
              height={layout.height}
              className="absolute inset-0 pointer-events-none"
            >
              <defs>
                <marker
                  id="arrow-member"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
                </marker>
                <marker
                  id="arrow-action"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="7"
                  markerHeight="7"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#4f46e5" />
                </marker>
              </defs>

              {/* memberOf hierarchy arrows */}
              {layout.memberEdges.map((edge) => {
                const dimmed =
                  highlightedEntityNames &&
                  (!highlightedEntityNames.has(edge.from.entity.name) ||
                    !highlightedEntityNames.has(edge.to.entity.name));
                return (
                  <g key={edge.key} opacity={dimmed ? 0.18 : 0.85}>
                    <path
                      d={buildEdgePath(edge.from, edge.to)}
                      fill="none"
                      stroke="#64748b"
                      strokeWidth={1.75}
                      markerEnd="url(#arrow-member)"
                    />
                  </g>
                );
              })}

              {/* Action Principal -> Resource flow arrows */}
              {actionEdges.map((edge) => (
                <path
                  key={edge.key}
                  d={buildEdgePath(edge.from, edge.to)}
                  fill="none"
                  stroke="#4f46e5"
                  strokeWidth={2.5}
                  strokeDasharray="6 4"
                  markerEnd="url(#arrow-action)"
                />
              ))}
            </svg>

            {/* Entity Cards Layer */}
            {layout.nodes.map((node) => {
              const meta = roleMeta(node.entity.role);
              const Icon = meta.icon;
              const isSelected = selectedEntity === node.entity.name;
              const isDimmed =
                highlightedEntityNames !== null && !highlightedEntityNames.has(node.entity.name);
              const hasSelfLoop = node.entity.memberOf.some(
                (m) => shortName(m) === node.entity.name
              );

              return (
                <div
                  key={node.entity.fullName}
                  onClick={() => {
                    setSelectedAction(null);
                    setSelectedEntity(isSelected ? null : node.entity.name);
                  }}
                  style={{
                    position: "absolute",
                    left: node.x,
                    top: node.y,
                    width: node.width
                  }}
                  className={`rounded-xl bg-white border-2 shadow-xs cursor-pointer transition-all select-none ${
                    isSelected
                      ? "border-indigo-600 ring-2 ring-indigo-200 shadow-md"
                      : meta.border
                  } ${isDimmed ? "opacity-30" : "opacity-100 hover:shadow-md"}`}
                >
                  <div
                    className={`px-3 py-2 rounded-t-[10px] border-b border-slate-100 flex items-center justify-between gap-2 ${meta.headerBg}`}
                  >
                    <div className="flex items-center gap-1.5 min-w-0">
                      <Icon className="w-3.5 h-3.5 text-slate-700 shrink-0" />
                      <span className="font-mono font-bold text-xs text-slate-900 truncate">
                        {node.entity.name}
                      </span>
                    </div>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase shrink-0 ${meta.badge}`}>
                      {meta.label}
                    </span>
                  </div>

                  <div className="px-3 py-2 space-y-1">
                    {node.entity.memberOf.length > 0 && (
                      <div className="flex items-center gap-1 text-[10px] text-slate-500">
                        <GitBranch className="w-3 h-3 text-slate-400 shrink-0" />
                        <span className="truncate">
                          in{" "}
                          <code className="font-mono text-slate-700 font-semibold">
                            [{node.entity.memberOf.map(shortName).join(", ")}]
                          </code>
                        </span>
                      </div>
                    )}

                    {hasSelfLoop && (
                      <div className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-[10px] font-medium text-amber-800">
                        Recursive hierarchy ({node.entity.name} ⊂ {node.entity.name})
                      </div>
                    )}

                    {node.entity.attributes.length === 0 ? (
                      <div className="text-[10px] italic text-slate-400">No custom attributes</div>
                    ) : (
                      <div className="pt-1 border-t border-slate-100 space-y-0.5">
                        {node.entity.attributes.map((attr) => (
                          <div
                            key={attr.name}
                            className="flex items-center justify-between text-[11px] font-mono gap-2"
                          >
                            <span className="text-slate-800 truncate">
                              {attr.name}
                              {attr.optional && <span className="text-slate-400">?</span>}
                            </span>
                            <span className="text-indigo-600 text-[10px] shrink-0">
                              {shortName(attr.type)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Bottom Inspector Strip */}
      {(activeActionObj || selectedEntityObj) && (
        <div className="px-4 py-3 bg-white border-t border-slate-200 text-xs flex flex-wrap items-center justify-between gap-3">
          {activeActionObj ? (
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="px-2 py-0.5 rounded bg-indigo-100 text-indigo-800 font-mono font-bold">
                  Action::&quot;{activeActionObj.name}&quot;
                </span>
                <span className="text-slate-600">
                  Principals:{" "}
                  <strong className="font-mono text-slate-900">
                    {activeActionObj.principals.map(shortName).join(", ") || "Any"}
                  </strong>{" "}
                  → Resources:{" "}
                  <strong className="font-mono text-slate-900">
                    {activeActionObj.resources.map(shortName).join(", ") || "Any"}
                  </strong>
                </span>
              </div>
              {activeActionObj.contextAttributes.length > 0 && (
                <div className="text-[11px] text-slate-500">
                  Context attributes:{" "}
                  {activeActionObj.contextAttributes.map((c) => (
                    <code
                      key={c.name}
                      className="mx-1 px-1.5 py-0.5 rounded bg-slate-100 text-slate-800 font-mono"
                    >
                      {c.name}
                      {c.optional ? "?" : ""}: {shortName(c.type)}
                    </code>
                  ))}
                </div>
              )}
            </div>
          ) : selectedEntityObj ? (
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-slate-900">{selectedEntityObj.fullName}</span>
                <span className="text-slate-500">
                  ({selectedEntityObj.attributes.length} attributes)
                </span>
              </div>
              <div className="text-[11px] text-slate-600">
                Applicable actions:{" "}
                {schema.actions
                  .filter(
                    (a) =>
                      a.principals.some((p) => shortName(p) === selectedEntityObj.name) ||
                      a.resources.some((r) => shortName(r) === selectedEntityObj.name)
                  )
                  .map((a) => a.name)
                  .join(", ") || "None directly (inherited via group/role)"}
              </div>
            </div>
          ) : null}

          <button
            onClick={() => {
              setSelectedAction(null);
              setSelectedEntity(null);
            }}
            className="text-[11px] font-semibold text-slate-500 hover:text-slate-800"
          >
            Clear selection
          </button>
        </div>
      )}
    </div>
  );
};
