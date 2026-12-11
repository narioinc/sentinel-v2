import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  CheckCircle2,
  ClipboardCheck,
  Flame,
  GitBranch,
  Play,
  Radar,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Webhook,
  XCircle
} from "lucide-react";

interface Props {
  appId: string;
  policyId: string;
  activeVersion: number;
  currentUser?: string | null;
  isAdmin: boolean;
  enabledFeatures: string[];
  apiFetch: <T = any>(path: string, init?: RequestInit) => Promise<T>;
}

type SubTab = "break-glass" | "policy-tests" | "access-reviews" | "blast-radius" | "gitops-promotions" | "siem-webhooks";

export const EnterpriseSuiteTab: React.FC<Props> = ({
  appId,
  policyId,
  activeVersion,
  currentUser,
  isAdmin,
  enabledFeatures,
  apiFetch
}) => {
  const qc = useQueryClient();
  const [subTab, setSubTab] = useState<SubTab>("break-glass");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const has = (f: string) => enabledFeatures.includes(f);

  // --- 1. Break-Glass state ---
  const [bgPrincipal, setBgPrincipal] = useState("bob");
  const [bgRole, setBgRole] = useState("Publisher");
  const [bgMins, setBgMins] = useState(30);
  const [bgTicket, setBgTicket] = useState("INC-9001");
  const [bgReason, setBgReason] = useState("Emergency production hotfix");

  const breakGlassQuery = useQuery<any[]>({
    queryKey: ["ee-break-glass", appId],
    enabled: subTab === "break-glass" && has("jit-break-glass"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/break-glass`)
  });

  const submitBgMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/break-glass`, {
        method: "POST",
        body: JSON.stringify({
          principalId: bgPrincipal.trim(),
          roleId: bgRole.trim(),
          durationMinutes: bgMins,
          ticketId: bgTicket.trim(),
          justification: bgReason.trim()
        })
      }),
    onSuccess: () => {
      setErrMsg(null);
      setStatusMsg("Break-glass elevation request submitted.");
      qc.invalidateQueries({ queryKey: ["ee-break-glass", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const reviewBgMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "approve" | "reject" }) =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/break-glass/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify({ comment: `${action}d via Enterprise Console` })
      }),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["ee-break-glass", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  // --- 2. Policy Tests & Guardrails state ---
  const [testRunResult, setTestRunResult] = useState<any | null>(null);
  const [caseName, setCaseName] = useState("Viewer can View Asset");
  const [casePrincipal, setCasePrincipal] = useState("alice");
  const [caseRole, setCaseRole] = useState("Viewer");
  const [caseAction, setCaseAction] = useState("View");
  const [caseResType, setCaseResType] = useState("Asset");
  const [caseResId, setCaseResId] = useState("hero-banner-q4");
  const [caseExpected, setCaseExpected] = useState(true);

  const testSuiteQuery = useQuery<any>({
    queryKey: ["ee-test-suite", appId, policyId],
    enabled: subTab === "policy-tests" && has("policy-test-suites"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/policies/${policyId}/test-suite`)
  });

  const saveCaseMutation = useMutation({
    mutationFn: () => {
      const existingCases = testSuiteQuery.data?.cases ?? [];
      return apiFetch(`/api/v1/apps/${appId}/enterprise/policies/${policyId}/test-suite`, {
        method: "PUT",
        body: JSON.stringify({
          policyId,
          blockActivationOnFailure: true,
          cases: [
            ...existingCases,
            {
              caseId: `case_${existingCases.length + 1}`,
              name: caseName,
              principalType: "User",
              principalId: casePrincipal,
              roles: caseRole ? [caseRole] : [],
              action: caseAction,
              resourceType: caseResType,
              resourceId: caseResId,
              expectedAllowed: caseExpected
            }
          ]
        })
      });
    },
    onSuccess: () => {
      setErrMsg(null);
      setStatusMsg("Assertion case saved to policy test suite.");
      qc.invalidateQueries({ queryKey: ["ee-test-suite", appId, policyId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const runSuiteMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/policies/${policyId}/versions/${activeVersion}/run-tests`, {
        method: "POST",
        body: JSON.stringify(null)
      }),
    onSuccess: (res) => {
      setErrMsg(null);
      setTestRunResult(res);
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  // --- 3. Access Reviews state ---
  const [reviewName, setReviewName] = useState("Q4 Access Recertification");
  const reviewsQuery = useQuery<any[]>({
    queryKey: ["ee-reviews", appId],
    enabled: subTab === "access-reviews" && has("access-reviews"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/access-reviews`)
  });

  const createReviewMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/access-reviews`, {
        method: "POST",
        body: JSON.stringify({ name: reviewName, dueInDays: 14, includeApiKeys: true })
      }),
    onSuccess: () => {
      setErrMsg(null);
      setStatusMsg("Access review campaign created.");
      qc.invalidateQueries({ queryKey: ["ee-reviews", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const decideReviewMutation = useMutation({
    mutationFn: ({ campaignId, itemId, decision }: { campaignId: string; itemId: string; decision: "Certify" | "Revoke" }) =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/access-reviews/${campaignId}/items/${itemId}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision })
      }),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["ee-reviews", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  // --- 4. Blast Radius & Least Privilege ---
  const [blastPrincipal, setBlastPrincipal] = useState("alice");
  const [blastResult, setBlastResult] = useState<any | null>(null);
  const leastPrivQuery = useQuery<any>({
    queryKey: ["ee-least-priv", appId],
    enabled: subTab === "blast-radius" && has("blast-radius-analytics"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/analytics/least-privilege?lookbackDays=90`)
  });

  const runBlastMutation = useMutation({
    mutationFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/analytics/blast-radius/${encodeURIComponent(blastPrincipal)}`),
    onSuccess: (res) => {
      setErrMsg(null);
      setBlastResult(res);
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  // --- 5. GitOps & Promotions ---
  const [gitRepo, setGitRepo] = useState("https://github.com/acme/sentinel-policies");
  const [gitBranch, setGitBranch] = useState("main");
  const [promoTo, setPromoTo] = useState("staging");
  const [promoResult, setPromoResult] = useState<any | null>(null);
  const [sigVerify, setSigVerify] = useState<any | null>(null);

  const pipelineQuery = useQuery<any>({
    queryKey: ["ee-pipeline", appId],
    enabled: subTab === "gitops-promotions" && has("env-promotion-pipelines"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/promotions/pipeline`)
  });

  const signBundleMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/policies/${policyId}/versions/${activeVersion}/sign`, {
        method: "POST",
        body: JSON.stringify({ gitBranch, gitCommitSha: "HEAD" })
      }),
    onSuccess: async () => {
      const ver = await apiFetch(`/api/v1/apps/${appId}/enterprise/policies/${policyId}/versions/${activeVersion}/verify-signature`);
      setSigVerify(ver);
      setStatusMsg(`Signed ${policyId} v${activeVersion} with cryptographic attestation.`);
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const promoteMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/promotions/execute`, {
        method: "POST",
        body: JSON.stringify({
          fromEnvironment: "dev",
          toEnvironment: promoTo,
          version: activeVersion,
          reason: `Promote v${activeVersion} to ${promoTo}`
        })
      }),
    onSuccess: (res) => {
      setErrMsg(null);
      setPromoResult(res);
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  // --- 6. SIEM Webhooks ---
  const [whName, setWhName] = useState("Splunk Security HEC");
  const [whProvider, setWhProvider] = useState("SplunkHec");
  const [whUrl, setWhUrl] = useState("simulate://splunk.internal/hec");

  const webhooksQuery = useQuery<any[]>({
    queryKey: ["ee-webhooks", appId],
    enabled: subTab === "siem-webhooks" && has("siem-webhooks"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/webhooks`)
  });

  const deliveriesQuery = useQuery<any[]>({
    queryKey: ["ee-webhook-deliveries", appId],
    enabled: subTab === "siem-webhooks" && has("siem-webhooks"),
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/enterprise/webhooks/deliveries`)
  });

  const createWebhookMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/webhooks`, {
        method: "POST",
        body: JSON.stringify({ name: whName, providerType: whProvider, endpointUrl: whUrl })
      }),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["ee-webhooks", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const testWebhookMutation = useMutation({
    mutationFn: (sinkId: string) =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/webhooks/${sinkId}/test`, { method: "POST" }),
    onSuccess: () => {
      setStatusMsg("Test SIEM event signed & delivered.");
      qc.invalidateQueries({ queryKey: ["ee-webhook-deliveries", appId] });
    },
    onError: (e: Error) => setErrMsg(e.message)
  });

  const deleteWebhookMutation = useMutation({
    mutationFn: (sinkId: string) =>
      apiFetch(`/api/v1/apps/${appId}/enterprise/webhooks/${sinkId}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ee-webhooks", appId] }),
    onError: (e: Error) => setErrMsg(e.message)
  });

  const subTabs: { id: SubTab; label: string; icon: React.ComponentType<{ className?: string }>; feature: string }[] = [
    { id: "break-glass", label: "JIT Break-Glass", icon: Flame, feature: "jit-break-glass" },
    { id: "policy-tests", label: "Policy Tests & Guardrails", icon: ShieldCheck, feature: "policy-test-suites" },
    { id: "access-reviews", label: "Access Reviews", icon: ClipboardCheck, feature: "access-reviews" },
    { id: "blast-radius", label: "Blast Radius", icon: Radar, feature: "blast-radius-analytics" },
    { id: "gitops-promotions", label: "GitOps & Promotions", icon: GitBranch, feature: "env-promotion-pipelines" },
    { id: "siem-webhooks", label: "SIEM Webhooks", icon: Webhook, feature: "siem-webhooks" }
  ];

  return (
    <div className="flex-1 p-6 space-y-5 overflow-y-auto bg-slate-50/40">
      {/* Header & Sub-Tab Strip */}
      <div className="bg-white border border-indigo-200 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-bold uppercase">
              Enterprise Suite (BSL 1.1)
            </span>
            <h2 className="text-sm font-bold text-slate-900">
              Governance, Compliance &amp; GitOps Workflows
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-500">
            {appId} · {policyId} v{activeVersion}
          </span>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {subTabs
            .filter((t) => has(t.feature))
            .map((t) => {
              const Icon = t.icon;
              return (
                <button
                  key={t.id}
                  onClick={() => {
                    setSubTab(t.id);
                    setStatusMsg(null);
                    setErrMsg(null);
                  }}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
                    subTab === t.id
                      ? "bg-indigo-600 text-white border-indigo-600"
                      : "bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100"
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" /> {t.label}
                </button>
              );
            })}
        </div>
      </div>

      {statusMsg && (
        <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 font-medium">
          {statusMsg}
        </div>
      )}
      {errMsg && (
        <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-800 font-medium">
          {errMsg}
        </div>
      )}

      {/* 1. JIT Break-Glass */}
      {subTab === "break-glass" && (
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-5 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">Request Break-Glass Elevation</h3>
            <input value={bgPrincipal} onChange={(e) => setBgPrincipal(e.target.value)} placeholder="Principal ID" className="w-full px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            <input value={bgRole} onChange={(e) => setBgRole(e.target.value)} placeholder="Target Role ID" className="w-full px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            <div className="grid grid-cols-2 gap-2">
              <input type="number" value={bgMins} onChange={(e) => setBgMins(Number(e.target.value))} placeholder="Minutes" className="px-2.5 py-1.5 text-xs border rounded-md font-mono" />
              <input value={bgTicket} onChange={(e) => setBgTicket(e.target.value)} placeholder="Ticket ID (e.g. INC-123)" className="px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            </div>
            <input value={bgReason} onChange={(e) => setBgReason(e.target.value)} placeholder="Justification" className="w-full px-2.5 py-1.5 text-xs border rounded-md" />
            <button onClick={() => submitBgMutation.mutate()} className="w-full py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold hover:bg-indigo-700">
              Submit Break-Glass Request
            </button>
          </div>
          <div className="col-span-7 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">Elevation Requests ({(breakGlassQuery.data ?? []).length})</h3>
            {(breakGlassQuery.data ?? []).map((r) => {
              const isSelf = !!currentUser && r.requestedBy?.toLowerCase() === currentUser.toLowerCase();
              return (
                <div key={r.requestId} className="p-3 rounded-lg border border-slate-200 bg-slate-50 flex items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-bold text-slate-900">
                      {r.principalId} → <code className="font-mono text-indigo-700">{r.roleId}</code> ({r.durationMinutes}m · {r.ticketId})
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {r.justification} · Status: <strong>{r.status}</strong> (by {r.requestedBy})
                    </div>
                  </div>
                  {r.status === "Pending" && isAdmin && (
                    <div className="flex gap-1">
                      <button
                        disabled={isSelf}
                        onClick={() => reviewBgMutation.mutate({ id: r.requestId, action: "approve" })}
                        className="px-2 py-1 rounded bg-emerald-600 text-white text-[11px] font-semibold disabled:opacity-40"
                      >
                        Approve
                      </button>
                      <button
                        onClick={() => reviewBgMutation.mutate({ id: r.requestId, action: "reject" })}
                        className="px-2 py-1 rounded bg-rose-600 text-white text-[11px] font-semibold"
                      >
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* 2. Policy Tests & Guardrails */}
      {subTab === "policy-tests" && (
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-5 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">Add Pre-Activation Assertion</h3>
            <input value={caseName} onChange={(e) => setCaseName(e.target.value)} placeholder="Assertion Name" className="w-full px-2.5 py-1.5 text-xs border rounded-md" />
            <div className="grid grid-cols-2 gap-2">
              <input value={casePrincipal} onChange={(e) => setCasePrincipal(e.target.value)} placeholder="Principal ID" className="px-2.5 py-1.5 text-xs border rounded-md font-mono" />
              <input value={caseRole} onChange={(e) => setCaseRole(e.target.value)} placeholder="Role (optional)" className="px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input value={caseAction} onChange={(e) => setCaseAction(e.target.value)} placeholder="Action" className="px-2 py-1.5 text-xs border rounded-md font-mono" />
              <input value={caseResType} onChange={(e) => setCaseResType(e.target.value)} placeholder="Res Type" className="px-2 py-1.5 text-xs border rounded-md font-mono" />
              <input value={caseResId} onChange={(e) => setCaseResId(e.target.value)} placeholder="Res ID" className="px-2 py-1.5 text-xs border rounded-md font-mono" />
            </div>
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={caseExpected} onChange={(e) => setCaseExpected(e.target.checked)} />
              Expected Allowed (uncheck for Expected Deny)
            </label>
            <div className="flex gap-2">
              <button onClick={() => saveCaseMutation.mutate()} className="flex-1 py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold">
                Save Assertion
              </button>
              <button onClick={() => runSuiteMutation.mutate()} className="flex-1 inline-flex items-center justify-center gap-1 py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold">
                <Play className="w-3.5 h-3.5" /> Run Suite (v{activeVersion})
              </button>
            </div>
          </div>
          <div className="col-span-7 bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase text-slate-600">
              Configured Assertions ({(testSuiteQuery.data?.cases ?? []).length})
            </h3>
            {testRunResult && (
              <div className={`p-3 rounded-lg border text-xs ${testRunResult.allPassed ? "bg-emerald-50 border-emerald-200" : "bg-rose-50 border-rose-200"}`}>
                <div className="font-bold">
                  Run Result (v{testRunResult.version}): {testRunResult.passedCount} Passed / {testRunResult.failedCount} Failed · {testRunResult.staticFindings.length} Static Finding(s)
                </div>
                {testRunResult.outcomes.map((o: any) => (
                  <div key={o.caseId} className="mt-1 flex items-center gap-1.5 font-mono text-[11px]">
                    {o.passed ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> : <XCircle className="w-3.5 h-3.5 text-rose-600" />}
                    {o.name} (expected={String(o.expectedAllowed)}, actual={String(o.actualAllowed)})
                  </div>
                ))}
                {testRunResult.staticFindings.map((f: any, idx: number) => (
                  <div key={idx} className="mt-1 text-[11px] text-amber-900 flex items-center gap-1">
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-600" /> [{f.severity}] {f.code}: {f.message}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 3. Access Reviews */}
      {subTab === "access-reviews" && (
        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-4">
          <div className="flex items-center gap-2">
            <input value={reviewName} onChange={(e) => setReviewName(e.target.value)} placeholder="Campaign Name" className="flex-1 px-3 py-1.5 text-xs border rounded-md" />
            <button onClick={() => createReviewMutation.mutate()} className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-semibold">
              Start Recertification Campaign
            </button>
          </div>
          {(reviewsQuery.data ?? []).map((c) => (
            <div key={c.campaignId} className="p-3 rounded-lg border border-slate-200 space-y-2">
              <div className="flex items-center justify-between text-xs font-bold">
                <span>{c.name} ({c.status})</span>
                <span className="font-mono text-slate-500">{c.items.length} item(s)</span>
              </div>
              {c.items.map((item: any) => (
                <div key={item.itemId} className="p-2 rounded bg-slate-50 border border-slate-100 flex items-center justify-between text-xs">
                  <div>
                    <span className="font-mono font-semibold">{item.subjectDisplay}</span> — {item.accessSummary}{" "}
                    <span className="px-1.5 py-0.5 rounded bg-slate-200 text-[10px] font-bold">{item.status}</span>
                  </div>
                  {item.status === "Pending" && isAdmin && (
                    <div className="flex gap-1">
                      <button onClick={() => decideReviewMutation.mutate({ campaignId: c.campaignId, itemId: item.itemId, decision: "Certify" })} className="px-2 py-0.5 rounded bg-emerald-600 text-white text-[11px] font-semibold">
                        Certify
                      </button>
                      <button onClick={() => decideReviewMutation.mutate({ campaignId: c.campaignId, itemId: item.itemId, decision: "Revoke" })} className="px-2 py-0.5 rounded bg-rose-600 text-white text-[11px] font-semibold">
                        Revoke
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      {/* 4. Blast Radius & Least Privilege */}
      {subTab === "blast-radius" && (
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase text-slate-600">Principal Blast-Radius Explorer</h3>
            <div className="flex gap-2">
              <input value={blastPrincipal} onChange={(e) => setBlastPrincipal(e.target.value)} placeholder="Principal ID (e.g. alice)" className="flex-1 px-2.5 py-1.5 text-xs border rounded-md font-mono" />
              <button onClick={() => runBlastMutation.mutate()} className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-semibold">
                Analyze
              </button>
            </div>
            {blastResult && (
              <div className="p-3 rounded-lg bg-slate-50 border text-xs space-y-1">
                <div>Active Roles: <strong className="font-mono">{blastResult.activeRoles.join(", ") || "None"}</strong></div>
                <div>Observed Decisions: <strong>{blastResult.observedDecisionsCount}</strong> ({blastResult.observedAllows} Allow / {blastResult.observedDenies} Deny)</div>
                <div>Unused Roles: <strong className="text-amber-700 font-mono">{blastResult.unusedRoles.join(", ") || "None"}</strong></div>
              </div>
            )}
          </div>
          <div className="col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-2">
            <h3 className="text-xs font-bold uppercase text-slate-600 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-amber-600" /> Least-Privilege Report (90d)
            </h3>
            {leastPrivQuery.data && (
              <div className="text-xs space-y-1.5">
                <div>Active Grants: <strong>{leastPrivQuery.data.totalActiveGrants}</strong> · Unused: <strong className="text-amber-700">{leastPrivQuery.data.unusedGrantsCount}</strong></div>
                {leastPrivQuery.data.unusedGrants.slice(0, 6).map((u: any) => (
                  <div key={u.grantId} className="p-2 rounded bg-amber-50 border border-amber-200 text-[11px]">
                    <strong className="font-mono">{u.principalId}</strong> ({u.roleId}) — {u.recommendation}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 5. GitOps & Promotions */}
      {subTab === "gitops-promotions" && (
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">GitOps Signed Policy Bundles</h3>
            <input value={gitRepo} onChange={(e) => setGitRepo(e.target.value)} placeholder="Git Repository URL" className="w-full px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            <input value={gitBranch} onChange={(e) => setGitBranch(e.target.value)} placeholder="Branch" className="w-full px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            <button onClick={() => signBundleMutation.mutate()} className="w-full py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold">
              Sign &amp; Verify {policyId} v{activeVersion}
            </button>
            {sigVerify && (
              <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs">
                <strong>{sigVerify.signatureValid && sigVerify.checksumMatchesCurrentBundle ? "VERIFIED" : "UNVERIFIED"}</strong> — {sigVerify.message}
              </div>
            )}
          </div>
          <div className="col-span-6 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">Environment Promotion Pipeline</h3>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              {(pipelineQuery.data?.stages ?? []).map((s: any) => (
                <span key={s.environmentName} className="px-2 py-1 rounded bg-slate-100 border font-mono font-semibold">
                  {s.environmentName}
                </span>
              ))}
            </div>
            <div className="flex gap-2">
              <select value={promoTo} onChange={(e) => setPromoTo(e.target.value)} className="flex-1 px-2.5 py-1.5 text-xs border rounded-md font-mono bg-white">
                <option value="dev">dev</option>
                <option value="staging">staging</option>
                <option value="prod">prod</option>
              </select>
              <button onClick={() => promoteMutation.mutate()} className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-semibold">
                Promote v{activeVersion}
              </button>
            </div>
            {promoResult && (
              <div className={`p-2.5 rounded-lg border text-xs ${promoResult.succeeded ? "bg-emerald-50 border-emerald-200" : "bg-rose-50 border-rose-200"}`}>
                <div className="font-bold">{promoResult.succeeded ? "PROMOTION SUCCEEDED" : "BLOCKED BY PIPELINE GATES"}</div>
                {promoResult.gateChecks.map((g: any) => (
                  <div key={g.gateName} className="text-[11px] font-mono">
                    {g.passed ? "✓" : "✗"} {g.gateName}: {g.detail}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 6. SIEM Webhooks */}
      {subTab === "siem-webhooks" && (
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-5 bg-white border border-slate-200 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-bold uppercase text-slate-600">Register SIEM / Alert Webhook</h3>
            <input value={whName} onChange={(e) => setWhName(e.target.value)} placeholder="Sink Name" className="w-full px-2.5 py-1.5 text-xs border rounded-md" />
            <select value={whProvider} onChange={(e) => setWhProvider(e.target.value)} className="w-full px-2.5 py-1.5 text-xs border rounded-md bg-white">
              <option value="SplunkHec">Splunk HEC</option>
              <option value="Datadog">Datadog</option>
              <option value="Slack">Slack</option>
              <option value="PagerDuty">PagerDuty</option>
              <option value="GenericWebhook">Generic Webhook</option>
            </select>
            <input value={whUrl} onChange={(e) => setWhUrl(e.target.value)} placeholder="https://... or simulate://..." className="w-full px-2.5 py-1.5 text-xs border rounded-md font-mono" />
            <button onClick={() => createWebhookMutation.mutate()} className="w-full py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold">
              Add Webhook Sink
            </button>
          </div>
          <div className="col-span-7 bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold uppercase text-slate-600">Active Sinks ({(webhooksQuery.data ?? []).length})</h3>
            {(webhooksQuery.data ?? []).map((s) => (
              <div key={s.sinkId} className="p-2.5 rounded-lg bg-slate-50 border flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-bold truncate">{s.name} ({s.providerType})</div>
                  <div className="font-mono text-[11px] text-slate-500 truncate">{s.endpointUrl}</div>
                </div>
                <div className="flex gap-1 shrink-0">
                  <button onClick={() => testWebhookMutation.mutate(s.sinkId)} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 text-[11px] font-semibold">
                    <Send className="w-3 h-3" /> Test
                  </button>
                  <button onClick={() => deleteWebhookMutation.mutate(s.sinkId)} className="p-1 rounded text-rose-600 hover:bg-rose-50">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
            {(deliveriesQuery.data ?? []).length > 0 && (
              <div className="pt-2 border-t text-[11px] space-y-1">
                <div className="font-bold text-slate-500 uppercase">Recent Signed Deliveries</div>
                {(deliveriesQuery.data ?? []).slice(0, 5).map((d) => (
                  <div key={d.deliveryId} className="font-mono text-slate-600">
                    [{d.status}] {d.eventType} · sig={d.signatureSha256.slice(0, 12)}...
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
