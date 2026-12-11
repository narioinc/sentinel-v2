import React, { useEffect, useMemo, useState } from "react";
import Editor from "@monaco-editor/react";
import { ReactFlow, Background, Controls, Node, Edge, Position } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Play, GitBranch, CheckCircle2, XCircle, Sparkles, ArrowRight, LogOut, LayoutList } from "lucide-react";
import { PlaygroundAuthGate, PlaygroundAuthStatus, PlaygroundUser } from "./AuthGate";
import { RuleMatchOverlay } from "./components/RuleMatchOverlay";
import {
  registerCedarLanguage,
  DecisionTreeNodeDto,
  PlaygroundEvaluateResponse,
  GenerateCedarResponse
} from "./cedar";

const API_BASE = (import.meta as any).env?.VITE_API_BASE || "";

interface Preset {
  name: string;
  namespace: string;
  schema: string;
  policies: string;
  principalType: string;
  principalId: string;
  roles: string;
  principalAttrs: string;
  resourceType: string;
  resourceId: string;
  resourceParents?: { type: string; id: string }[];
  resourceAttrs: string;
  additionalEntities?: { type: string; id: string; parents?: { type: string; id: string }[]; attributes?: Record<string, unknown> }[];
  action: string;
}

const PRESETS: Preset[] = [
  {
    name: "1. RBAC + Legal-Hold Forbid Override",
    namespace: "FleetMediaApp",
    schema: `namespace FleetMediaApp {
  entity Role;
  entity User in [Role] {
    departmentId: String
  };
  entity Asset {
    departmentId: String,
    status: String,
    legalHold: Bool
  };

  action "View", "Edit", "Delete" appliesTo {
    principal: [User],
    resource: [Asset]
  };
}`,
    policies: `@id("editor-dept-edit")\npermit (\n  principal in FleetMediaApp::Role::"Editor",\n  action in [FleetMediaApp::Action::"View", FleetMediaApp::Action::"Edit"],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  principal.departmentId == resource.departmentId &&\n  resource.status == "Draft"\n};\n\n@id("legal-hold-forbid")\nforbid (\n  principal,\n  action in [FleetMediaApp::Action::"Edit", FleetMediaApp::Action::"Delete"],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  resource.legalHold == true\n};`,
    principalType: "User",
    principalId: "alice",
    roles: "Editor",
    principalAttrs: '{\n  "departmentId": "dept_eng"\n}',
    resourceType: "Asset",
    resourceId: "ast_404",
    resourceAttrs: '{\n  "departmentId": "dept_eng",\n  "status": "Draft",\n  "legalHold": true\n}',
    action: "Edit"
  },
  {
    name: "2. Pure ABAC Clearance & Region Match",
    namespace: "GridTelemetryApp",
    schema: `namespace GridTelemetryApp {
  entity Operator {
    clearanceLevel: Long,
    region: String
  };
  entity SubstationAsset {
    classificationLevel: Long,
    region: String
  };

  action "ReadTelemetry", "DispatchCommand" appliesTo {
    principal: [Operator],
    resource: [SubstationAsset]
  };
}`,
    policies: `@id("abac-clearance-read")\npermit (\n  principal is GridTelemetryApp::Operator,\n  action == GridTelemetryApp::Action::"ReadTelemetry",\n  resource is GridTelemetryApp::SubstationAsset\n)\nwhen {\n  principal.clearanceLevel >= resource.classificationLevel &&\n  principal.region == resource.region\n};`,
    principalType: "Operator",
    principalId: "op_19",
    roles: "",
    principalAttrs: '{\n  "clearanceLevel": 4,\n  "region": "us-east"\n}',
    resourceType: "SubstationAsset",
    resourceId: "sub_09",
    resourceAttrs: '{\n  "classificationLevel": 3,\n  "region": "us-east"\n}',
    action: "ReadTelemetry"
  },
  {
    name: "3. App-to-App (M2M) ExternalApp Check",
    namespace: "MediaVaultApp",
    schema: `namespace MediaVaultApp {
  entity Role;
  entity ExternalApp in [Role];
  entity Asset {
    classification: String
  };

  action "ReadMetadata", "ReadAsset" appliesTo {
    principal: [ExternalApp],
    resource: [Asset]
  };
}`,
    policies: `@id("m2m-analytics-sync")\npermit (\n  principal is MediaVaultApp::ExternalApp,\n  action == MediaVaultApp::Action::"ReadMetadata",\n  resource is MediaVaultApp::Asset\n)\nwhen {\n  principal in MediaVaultApp::Role::"CrossAppAnalytics" &&\n  resource.classification != "Restricted"\n};`,
    principalType: "ExternalApp",
    principalId: "app_analytics_02",
    roles: "CrossAppAnalytics",
    principalAttrs: "{}",
    resourceType: "Asset",
    resourceId: "keynote_2026",
    resourceAttrs: '{\n  "classification": "Internal"\n}',
    action: "ReadMetadata"
  },
  {
    name: "4. 4-Level Hierarchical Org (Downward-Only + Clearance Forbid)",
    namespace: "GlobalCorpOrg",
    schema: `namespace GlobalCorpOrg {
  entity Role;
  entity OrgUnit in [OrgUnit];
  entity Project in [OrgUnit];
  entity User in [Role] {
    homeOrg: OrgUnit,
    clearanceLevel: Long
  };
  entity Document in [Project, OrgUnit] {
    classificationLevel: Long,
    legalHold: Bool
  };

  action "View", "Edit", "Delete" appliesTo {
    principal: [User],
    resource: [Document]
  };
}`,
    policies: `@id("org-manager-subtree-access")\npermit (\n  principal in GlobalCorpOrg::Role::"OrgManager",\n  action in [GlobalCorpOrg::Action::"View", GlobalCorpOrg::Action::"Edit"],\n  resource is GlobalCorpOrg::Document\n)\nwhen {\n  resource in principal.homeOrg\n};\n\n@id("forbid-insufficient-clearance")\nforbid (\n  principal is GlobalCorpOrg::User,\n  action,\n  resource is GlobalCorpOrg::Document\n)\nwhen {\n  resource.classificationLevel > principal.clearanceLevel\n};`,
    principalType: "User",
    principalId: "vp_marcus",
    roles: "OrgManager",
    principalAttrs: '{\n  "homeOrg": "region_emea",\n  "clearanceLevel": 4\n}',
    resourceType: "Document",
    resourceId: "doc_eu_platform_spec",
    resourceParents: [{ type: "Project", id: "proj_k8s_mesh" }],
    resourceAttrs: '{\n  "classificationLevel": 2,\n  "legalHold": false\n}',
    additionalEntities: [
      { type: "OrgUnit", id: "corp_global", parents: [] },
      { type: "OrgUnit", id: "region_emea", parents: [{ type: "OrgUnit", id: "corp_global" }] },
      { type: "OrgUnit", id: "div_emea_eng", parents: [{ type: "OrgUnit", id: "region_emea" }] },
      { type: "OrgUnit", id: "team_eu_platform", parents: [{ type: "OrgUnit", id: "div_emea_eng" }] },
      { type: "Project", id: "proj_k8s_mesh", parents: [{ type: "OrgUnit", id: "team_eu_platform" }] }
    ],
    action: "Edit"
  }
];

function buildDecisionFlowGraph(
  root: DecisionTreeNodeDto,
  finalAllowed: boolean,
  onSelectNode: (n: DecisionTreeNodeDto) => void
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = [];
  const edges: Edge[] = [];
  let leafIndex = 0;

  function walk(node: DecisionTreeNodeDto, depth: number): number {
    const children = node.children ?? [];
    let x: number;

    if (children.length === 0) {
      x = leafIndex * 290;
      leafIndex += 1;
    } else {
      const xs = children.map((child) => {
        const cx = walk(child, depth + 1);
        const activeColor = finalAllowed ? "#059669" : "#dc2626";
        edges.push({
          id: `${node.nodeId}->${child.nodeId}`,
          source: node.nodeId,
          target: child.nodeId,
          animated: child.isOnCausalPath,
          style: {
            stroke: child.isOnCausalPath ? activeColor : "#cbd5e1",
            strokeWidth: child.isOnCausalPath ? 3 : 1.5
          }
        });
        return cx;
      });
      x = (Math.min(...xs) + Math.max(...xs)) / 2;
    }

    const border = node.isOnCausalPath
      ? finalAllowed
        ? "2px solid #059669"
        : "2px solid #dc2626"
      : "1px solid #cbd5e1";

    const background = node.isOnCausalPath
      ? finalAllowed
        ? "#ecfdf5"
        : "#fef2f2"
      : node.evaluatedResult
      ? "#fffbeb"
      : "#f8fafc";

    nodes.push({
      id: node.nodeId,
      position: { x, y: depth * 135 },
      sourcePosition: Position.Bottom,
      targetPosition: Position.Top,
      data: {
        label: (
          <div onClick={() => onSelectNode(node)} className="text-left text-xs space-y-1 cursor-pointer">
            <div className="flex items-center justify-between gap-2 font-bold">
              <span className="text-[10px] uppercase tracking-wider text-slate-500">{node.nodeType}</span>
              <span className={node.evaluatedResult ? "text-emerald-700" : "text-rose-700"}>
                {node.evaluatedResult ? "TRUE" : "FALSE"}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-900 break-words leading-snug">{node.label}</div>
            {node.resolvedValues && Object.keys(node.resolvedValues).length > 0 && (
              <div className="text-[10px] font-mono bg-white/80 border border-slate-200 rounded px-1.5 py-0.5 text-slate-600 truncate">
                {JSON.stringify(node.resolvedValues)}
              </div>
            )}
          </div>
        )
      },
      style: { width: 260, borderRadius: 12, padding: 10, border, background }
    });

    return x;
  }

  walk(root, 0);
  return { nodes, edges };
}

export const PolicyPlaygroundApp: React.FC = () => {
  const [mode, setMode] = useState<"sandbox" | "nl-generator">("sandbox");
  const [editorView, setEditorView] = useState<"split" | "policies" | "schema">("split");
  const [validateSchema, setValidateSchema] = useState(true);
  const [nlPreviewTab, setNlPreviewTab] = useState<"split" | "policies" | "schema">("split");
  const [nlTargetMode, setNlTargetMode] = useState<"custom" | "app">("custom");
  const [nlNamespace, setNlNamespace] = useState("DocumentVaultApp");
  const [presetIdx, setPresetIdx] = useState(0);
  const [namespace, setNamespace] = useState(PRESETS[0].namespace);
  const [schema, setSchema] = useState(PRESETS[0].schema);
  const [policies, setPolicies] = useState(PRESETS[0].policies);
  const [principalType, setPrincipalType] = useState(PRESETS[0].principalType);
  const [principalId, setPrincipalId] = useState(PRESETS[0].principalId);
  const [roles, setRoles] = useState(PRESETS[0].roles);
  const [principalAttrs, setPrincipalAttrs] = useState(PRESETS[0].principalAttrs);
  const [resourceType, setResourceType] = useState(PRESETS[0].resourceType);
  const [resourceId, setResourceId] = useState(PRESETS[0].resourceId);
  const [resourceAttrs, setResourceAttrs] = useState(PRESETS[0].resourceAttrs);
  const [action, setAction] = useState(PRESETS[0].action);

  const [result, setResult] = useState<PlaygroundEvaluateResponse | null>(null);
  const [resultView, setResultView] = useState<"tree" | "rule-match">("tree");
  const [selectedNode, setSelectedNode] = useState<DecisionTreeNodeDto | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [authLoading, setAuthLoading] = useState(true);
  const [authStatus, setAuthStatus] = useState<PlaygroundAuthStatus | null>(null);
  const [currentUser, setCurrentUser] = useState<PlaygroundUser | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const [bs, me] = await Promise.all([
          fetch(`${API_BASE}/api/v1/auth/bootstrap-status`, { credentials: "include" }).then((r) => r.json()),
          fetch(`${API_BASE}/api/v1/auth/me`, { credentials: "include" }).then((r) => (r.ok ? r.json() : null))
        ]);
        setAuthStatus(bs);
        setCurrentUser(me);
      } finally {
        setAuthLoading(false);
      }
    })();
  }, []);

  // Plain-English to Cedar Authoring State
  const [targetAppId, setTargetAppId] = useState("app_brand_dam");
  const [nlPrompt, setNlPrompt] = useState(
    "Users in roles 'Viewer', 'Editor', and 'ComplianceOfficer' have a 'departmentId' attribute. Assets live inside folders and have 'departmentId', 'status' ('Published' or 'Draft'), and 'legalHold' (boolean). Viewers can 'View' and 'Download' Published assets in their department. Editors can 'View', 'Upload', and 'Edit' assets in their department. Nobody can Edit or Delete when legalHold is true."
  );
  const [nlResult, setNlResult] = useState<GenerateCedarResponse | null>(null);
  const [nlLoading, setNlLoading] = useState(false);

  const applyPreset = (idx: number) => {
    const p = PRESETS[idx];
    setPresetIdx(idx);
    setNamespace(p.namespace);
    setSchema(p.schema);
    setPolicies(p.policies);
    setPrincipalType(p.principalType);
    setPrincipalId(p.principalId);
    setRoles(p.roles);
    setPrincipalAttrs(p.principalAttrs);
    setResourceType(p.resourceType);
    setResourceId(p.resourceId);
    setResourceAttrs(p.resourceAttrs);
    setAction(p.action);
    setResult(null);
    setSelectedNode(null);
  };

  const evaluate = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const pAttrs = JSON.parse(principalAttrs || "{}");
      const rAttrs = JSON.parse(resourceAttrs || "{}");
      const res = await fetch(`${API_BASE}/api/v1/playground/evaluate`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          namespace,
          policies,
          schema: validateSchema && schema.trim() ? schema : null,
          principal: {
            type: principalType,
            id: principalId,
            roles: roles.split(",").map((s) => s.trim()).filter(Boolean),
            attributes: pAttrs
          },
          action,
          resource: {
            type: resourceType,
            id: resourceId,
            parents: PRESETS[presetIdx]?.resourceParents ?? [],
            attributes: rAttrs
          },
          additionalEntities: PRESETS[presetIdx]?.additionalEntities ?? []
        })
      });
      const body = await res.json();
      if (!res.ok) {
        const errs = Array.isArray(body.errors) && body.errors.length > 0 ? `: ${body.errors.join("; ")}` : "";
        throw new Error((body.detail || body.title || "Evaluation failed") + errs);
      }
      setResult(body);
      setSelectedNode(body.decisionTree);
    } catch (err: any) {
      setErrorMsg(err.message || "Invalid input or Cedar syntax");
    } finally {
      setLoading(false);
    }
  };

  const generateFromEnglish = async () => {
    setNlLoading(true);
    setErrorMsg(null);
    try {
      const res =
        nlTargetMode === "custom"
          ? await fetch(`${API_BASE}/api/v1/playground/generate`, {
              method: "POST",
              credentials: "include",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ namespace: nlNamespace.trim() || "CustomApp", description: nlPrompt })
            })
          : await fetch(`${API_BASE}/api/v1/apps/${targetAppId}/policies/generate`, {
              method: "POST",
              credentials: "include",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ description: nlPrompt, useExistingSchema: false, allowSchemaExtensions: true })
            });
      const body = await res.json();
      if (!res.ok) throw new Error(body.detail || "Generation failed");
      setNlResult(body);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setNlLoading(false);
    }
  };

  const graph = useMemo(
    () =>
      result
        ? buildDecisionFlowGraph(result.decisionTree, result.allowed, setSelectedNode)
        : { nodes: [], edges: [] },
    [result]
  );

  if (authLoading) {
    return <div className="h-screen bg-slate-950 text-slate-300 flex items-center justify-center text-sm">Loading Sentinel Playground...</div>;
  }

  if (!currentUser && authStatus) {
    return <PlaygroundAuthGate status={authStatus} apiBase={API_BASE} onAuthenticated={(u) => setCurrentUser(u)} />;
  }

  return (
    <div className="h-screen flex flex-col bg-slate-50">
      <header className="h-14 bg-indigo-950 text-white px-6 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <GitBranch className="w-5 h-5 text-amber-400" />
          <span className="font-bold text-base">Sentinel Access Control — Policy Playground</span>
          <div className="flex items-center gap-1 ml-3 bg-indigo-900/80 p-1 rounded-lg border border-indigo-800">
            <button
              onClick={() => setMode("sandbox")}
              className={`px-2.5 py-1 text-xs font-semibold rounded ${
                mode === "sandbox" ? "bg-indigo-600 text-white" : "text-indigo-200 hover:text-white"
              }`}
            >
              Decision Tree Sandbox
            </button>
            <button
              onClick={() => setMode("nl-generator")}
              className={`px-2.5 py-1 text-xs font-semibold rounded flex items-center gap-1 ${
                mode === "nl-generator" ? "bg-indigo-600 text-white" : "text-indigo-200 hover:text-white"
              }`}
            >
              <Sparkles className="w-3 h-3 text-amber-300" /> Plain-English to Cedar
            </button>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {mode === "sandbox" && (
            <select
              value={presetIdx}
              onChange={(e) => applyPreset(Number(e.target.value))}
              className="bg-indigo-900 border border-indigo-700 text-xs rounded-md px-2.5 py-1.5 text-white"
            >
              {PRESETS.map((p, i) => (
                <option key={p.name} value={i}>
                  Preset: {p.name}
                </option>
              ))}
            </select>
          )}
          {currentUser && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-indigo-200 font-semibold">{currentUser.displayName}</span>
              <span className="px-1.5 py-0.5 text-[10px] rounded bg-indigo-700 uppercase">{currentUser.role}</span>
              <button
                onClick={async () => {
                  await fetch(`${API_BASE}/api/v1/auth/logout`, { method: "POST", credentials: "include" });
                  setCurrentUser(null);
                }}
                className="p-1.5 rounded hover:bg-indigo-800 text-indigo-300 hover:text-white"
                title="Sign Out"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>
      </header>

      {mode === "sandbox" ? (
        <div className="flex-1 grid grid-cols-12 divide-x divide-slate-200 overflow-hidden">
          <section className="col-span-4 flex flex-col bg-white overflow-hidden">
            <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-1 bg-slate-200/70 p-0.5 rounded-md">
                {(["split", "schema", "policies"] as const).map((v) => (
                  <button
                    key={v}
                    onClick={() => setEditorView(v)}
                    className={`px-2 py-0.5 text-[11px] font-semibold rounded transition ${
                      editorView === v ? "bg-white text-indigo-700 shadow-xs" : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    {v === "split" ? "Split" : v === "schema" ? "Schema" : "Policies"}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <label className="inline-flex items-center gap-1 text-[11px] text-slate-600 cursor-pointer" title="Strictly validate policies against the Cedar schema">
                  <input
                    type="checkbox"
                    checked={validateSchema}
                    onChange={(e) => setValidateSchema(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  Strict Schema
                </label>
                <input
                  value={namespace}
                  onChange={(e) => setNamespace(e.target.value)}
                  title="Cedar Namespace"
                  className="border rounded px-2 py-0.5 text-xs font-mono w-28"
                />
              </div>
            </div>

            <div className="flex-1 flex flex-col divide-y divide-slate-200 overflow-hidden">
              {(editorView === "split" || editorView === "schema") && (
                <div className={`flex flex-col ${editorView === "split" ? "h-1/2" : "flex-1"} min-h-0`}>
                  <div className="px-3 py-1 bg-indigo-50/60 border-b border-slate-200 flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-indigo-800">
                      1a. Cedar Schema (.cedarschema)
                    </span>
                    <span className="text-[10px] text-slate-500">
                      {validateSchema ? "Active in compiler validation" : "Disabled (schemaless)"}
                    </span>
                  </div>
                  <div className="flex-1 min-h-0">
                    <Editor
                      beforeMount={registerCedarLanguage}
                      language="cedar"
                      value={schema}
                      onChange={(v) => setSchema(v ?? "")}
                      options={{ minimap: { enabled: false }, fontSize: 12, wordWrap: "on" }}
                    />
                  </div>
                </div>
              )}

              {(editorView === "split" || editorView === "policies") && (
                <div className={`flex flex-col ${editorView === "split" ? "h-1/2" : "flex-1"} min-h-0`}>
                  <div className="px-3 py-1 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600">
                      1b. Cedar Policies (.cedar)
                    </span>
                  </div>
                  <div className="flex-1 min-h-0">
                    <Editor
                      beforeMount={registerCedarLanguage}
                      language="cedar"
                      value={policies}
                      onChange={(v) => setPolicies(v ?? "")}
                      options={{ minimap: { enabled: false }, fontSize: 12, wordWrap: "on" }}
                    />
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className="col-span-3 p-4 space-y-4 overflow-y-auto bg-white">
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-600 border-b pb-2">
              2. Principal, Role & Resource
            </h2>
            <div className="space-y-2">
              <label className="block text-xs font-semibold">Principal Type & ID</label>
              <div className="grid grid-cols-2 gap-2">
                <input value={principalType} onChange={(e) => setPrincipalType(e.target.value)} className="border rounded-md px-2.5 py-1.5 text-xs font-mono" />
                <input value={principalId} onChange={(e) => setPrincipalId(e.target.value)} className="border rounded-md px-2.5 py-1.5 text-xs font-mono" />
              </div>
              <label className="block text-xs font-semibold">Assigned Roles (comma-separated)</label>
              <input value={roles} onChange={(e) => setRoles(e.target.value)} className="w-full border rounded-md px-2.5 py-1.5 text-xs font-mono" />
              <label className="block text-xs font-semibold">Principal Attributes (JSON)</label>
              <textarea rows={3} value={principalAttrs} onChange={(e) => setPrincipalAttrs(e.target.value)} className="w-full border rounded-md p-2 text-xs font-mono" />
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200">
              <label className="block text-xs font-semibold">Resource Type & ID</label>
              <div className="grid grid-cols-2 gap-2">
                <input value={resourceType} onChange={(e) => setResourceType(e.target.value)} className="border rounded-md px-2.5 py-1.5 text-xs font-mono" />
                <input value={resourceId} onChange={(e) => setResourceId(e.target.value)} className="border rounded-md px-2.5 py-1.5 text-xs font-mono" />
              </div>
              <label className="block text-xs font-semibold">Resource Attributes (JSON)</label>
              <textarea rows={4} value={resourceAttrs} onChange={(e) => setResourceAttrs(e.target.value)} className="w-full border rounded-md p-2 text-xs font-mono" />
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200">
              <label className="block text-xs font-semibold">Action</label>
              <input value={action} onChange={(e) => setAction(e.target.value)} className="w-full border rounded-md px-2.5 py-1.5 text-xs font-mono" />
            </div>

            {errorMsg && <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{errorMsg}</div>}

            <button
              onClick={evaluate}
              disabled={loading}
              className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold flex items-center justify-center gap-2 shadow-sm"
            >
              <Play className="w-4 h-4" />
              {loading ? "Evaluating..." : "Evaluate & Render Decision Tree"}
            </button>
          </section>

          <section className="col-span-5 flex flex-col bg-slate-50">
            <div className="px-4 py-2.5 bg-white border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-600">3. Decision View</span>
                <div className="inline-flex rounded-md border border-slate-200 bg-slate-100 p-0.5">
                  <button
                    onClick={() => setResultView("tree")}
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold transition ${
                      resultView === "tree"
                        ? "bg-white text-indigo-700 shadow-xs"
                        : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    <GitBranch className="w-3 h-3" /> Decision Tree
                  </button>
                  <button
                    onClick={() => setResultView("rule-match")}
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold transition ${
                      resultView === "rule-match"
                        ? "bg-white text-indigo-700 shadow-xs"
                        : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    <LayoutList className="w-3 h-3" /> Rule Match
                  </button>
                </div>
              </div>
              {result && (
                <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold ${result.allowed ? "bg-emerald-100 text-emerald-800" : "bg-rose-100 text-rose-800"}`}>
                  {result.allowed ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
                  {result.allowed ? "ALLOWED" : "DENIED"} · {result.resolutionOutcome} ({result.evaluationDurationMs} ms)
                </span>
              )}
            </div>
            <div className="flex-1 relative min-h-0">
              {result ? (
                resultView === "rule-match" ? (
                  <RuleMatchOverlay policiesText={policies} result={result} />
                ) : (
                  <ReactFlow nodes={graph.nodes} edges={graph.edges} fitView>
                    <Background />
                    <Controls />
                  </ReactFlow>
                )
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-400 px-8 text-center">
                  Click "Evaluate & Render Decision Tree" to inspect the causal decision graph and rule-match overlay.
                </div>
              )}
            </div>
            {resultView === "tree" && selectedNode && (
              <div className="p-3 bg-white border-t border-slate-200 text-xs space-y-1 max-h-40 overflow-y-auto">
                <div className="flex items-center justify-between font-bold">
                  <span>Selected Node: {selectedNode.nodeType} ({selectedNode.label})</span>
                  <span className={selectedNode.isOnCausalPath ? "text-indigo-700" : "text-slate-400"}>
                    {selectedNode.isOnCausalPath ? "ON CAUSAL PATH" : "Non-Determining Branch"}
                  </span>
                </div>
                {selectedNode.detail && <p className="text-slate-600 font-mono text-[11px]">{selectedNode.detail}</p>}
                {selectedNode.resolvedValues && (
                  <pre className="bg-slate-50 p-2 rounded border text-[11px] font-mono overflow-x-auto">
                    {JSON.stringify(selectedNode.resolvedValues, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </section>
        </div>
      ) : (
        <div className="flex-1 grid grid-cols-12 gap-6 p-6 bg-white overflow-hidden">
          <div className="col-span-5 flex flex-col space-y-3 overflow-y-auto">
            <h2 className="text-sm font-bold flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-indigo-600" /> Plain-English to Cedar Schema &amp; Policies
            </h2>
            <p className="text-xs text-slate-500">
              Describe your entities, containers (Organization/Folder/Workspace), roles, attributes, and rules.
              Synthesizes and strictly compiler-validates <strong>both</strong> a Cedar Schema (<code>.cedarschema</code>) and Cedar Policies (<code>.cedar</code>).
            </p>
            <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-lg border border-slate-200">
              <button
                onClick={() => setNlTargetMode("custom")}
                className={`flex-1 py-1 text-xs font-semibold rounded ${nlTargetMode === "custom" ? "bg-white text-indigo-700 shadow-xs" : "text-slate-600"}`}
              >
                New Custom Namespace
              </button>
              <button
                onClick={() => setNlTargetMode("app")}
                className={`flex-1 py-1 text-xs font-semibold rounded ${nlTargetMode === "app" ? "bg-white text-indigo-700 shadow-xs" : "text-slate-600"}`}
              >
                Registered App
              </button>
            </div>
            {nlTargetMode === "custom" ? (
              <>
                <label className="text-xs font-semibold">Cedar Namespace</label>
                <input
                  value={nlNamespace}
                  onChange={(e) => setNlNamespace(e.target.value)}
                  placeholder="e.g. DocumentVaultApp"
                  className="border rounded-md px-3 py-1.5 text-xs font-mono"
                />
              </>
            ) : (
              <>
                <label className="text-xs font-semibold">Registered App ID</label>
                <input value={targetAppId} onChange={(e) => setTargetAppId(e.target.value)} className="border rounded-md px-3 py-1.5 text-xs font-mono" />
              </>
            )}
            <label className="text-xs font-semibold">Plain-English Domain &amp; Policy Description</label>
            <textarea rows={9} value={nlPrompt} onChange={(e) => setNlPrompt(e.target.value)} className="border rounded-lg p-3 text-xs leading-relaxed" />
            {errorMsg && <div className="text-xs text-rose-600">{errorMsg}</div>}
            <button
              onClick={generateFromEnglish}
              disabled={nlLoading}
              className="py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold"
            >
              {nlLoading ? "Synthesizing Schema + Policies..." : "Generate Validated Schema & Policies"}
            </button>
            {nlResult?.explanation && nlResult.explanation.length > 0 && (
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1">
                <div className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Synthesis Summary</div>
                <ul className="list-disc pl-4 text-xs text-slate-700 space-y-0.5">
                  {nlResult.explanation.map((line, idx) => (
                    <li key={idx}>{line}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <div className="col-span-7 flex flex-col border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-4 py-2.5 bg-slate-50 border-b flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2">
                <div className="flex items-center gap-1 bg-slate-200/70 p-0.5 rounded-md">
                  {(["split", "schema", "policies"] as const).map((tab) => (
                    <button
                      key={tab}
                      onClick={() => setNlPreviewTab(tab)}
                      className={`px-2 py-0.5 text-[11px] font-semibold rounded ${nlPreviewTab === tab ? "bg-white text-indigo-700 shadow-xs" : "text-slate-600"}`}
                    >
                      {tab === "split" ? "Split (Schema + Policies)" : tab === "schema" ? "Schema (.cedarschema)" : "Policies (.cedar)"}
                    </button>
                  ))}
                </div>
                {nlResult?.compilerValidated && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800">
                    Cedar Compiler Verified · Not Applied
                  </span>
                )}
              </div>
              {nlResult && (
                <button
                  onClick={() => {
                    setNamespace(nlResult.namespace);
                    setSchema(nlResult.generatedSchema);
                    setPolicies(nlResult.generatedPolicies);
                    setValidateSchema(true);
                    setEditorView("split");
                    setResult(null);
                    setSelectedNode(null);
                    setMode("sandbox");
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1 rounded bg-indigo-600 text-white text-xs font-semibold"
                >
                  Open Schema + Policies in Sandbox <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <div className="flex-1 flex flex-col divide-y divide-slate-200 min-h-[420px] overflow-hidden">
              {(nlPreviewTab === "split" || nlPreviewTab === "schema") && (
                <div className={`flex flex-col ${nlPreviewTab === "split" ? "h-1/2" : "flex-1"} min-h-0`}>
                  <div className="px-3 py-1 bg-indigo-50/60 border-b border-slate-200 text-[11px] font-bold uppercase tracking-wider text-indigo-800">
                    Generated Cedar Schema (.cedarschema)
                  </div>
                  <div className="flex-1 min-h-0">
                    <Editor
                      beforeMount={registerCedarLanguage}
                      language="cedar"
                      value={nlResult?.generatedSchema ?? "// Click 'Generate Validated Schema & Policies' to synthesize a .cedarschema"}
                      options={{ readOnly: true, minimap: { enabled: false }, fontSize: 12 }}
                    />
                  </div>
                </div>
              )}
              {(nlPreviewTab === "split" || nlPreviewTab === "policies") && (
                <div className={`flex flex-col ${nlPreviewTab === "split" ? "h-1/2" : "flex-1"} min-h-0`}>
                  <div className="px-3 py-1 bg-slate-50 border-b border-slate-200 text-[11px] font-bold uppercase tracking-wider text-slate-600">
                    Generated Cedar Policies (.cedar)
                  </div>
                  <div className="flex-1 min-h-0">
                    <Editor
                      beforeMount={registerCedarLanguage}
                      language="cedar"
                      value={nlResult?.generatedPolicies ?? "// Click 'Generate Validated Schema & Policies' to synthesize .cedar policies"}
                      options={{ readOnly: true, minimap: { enabled: false }, fontSize: 12 }}
                    />
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
