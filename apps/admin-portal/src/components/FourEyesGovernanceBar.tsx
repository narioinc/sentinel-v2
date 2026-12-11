import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, GitCompare, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

interface GovernanceSettings {
  appId: string;
  requireFourEyesApproval: boolean;
  updatedBy?: string | null;
  updatedAtUtc?: string | null;
}

interface ReplayImpact {
  totalEvaluated: number;
  unchangedCount: number;
  allowToDenyCount: number;
  denyToAllowCount: number;
}

interface ApprovalRequest {
  approvalId: string;
  appId: string;
  policyId: string;
  targetVersion: number;
  status: string;
  requestedBy: string;
  requestedAtUtc: string;
  reason?: string | null;
  reviewedBy?: string | null;
  replayImpact?: ReplayImpact | null;
}

interface Props {
  appId: string;
  policyId: string;
  selectedVersion?: number | null;
  currentUser?: string | null;
  isAdmin: boolean;
  apiFetch: <T = any>(path: string, init?: RequestInit) => Promise<T>;
  onApproved?: () => void;
  onInspectDiff?: (policyId: string, targetVersion: number) => void;
}

export function FourEyesGovernanceBar({
  appId,
  policyId,
  selectedVersion,
  currentUser,
  isAdmin,
  apiFetch,
  onApproved,
  onInspectDiff,
}: Props) {
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const settingsQuery = useQuery<GovernanceSettings>({
    queryKey: ["governance-settings", appId],
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/governance/settings`),
    enabled: !!appId,
  });

  const approvalsQuery = useQuery<ApprovalRequest[]>({
    queryKey: ["approval-requests", appId],
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/approval-requests`),
    enabled: !!appId,
  });

  const toggleMutation = useMutation({
    mutationFn: (enabled: boolean) =>
      apiFetch(`/api/v1/apps/${appId}/governance/settings`, {
        method: "PUT",
        body: JSON.stringify({ requireFourEyesApproval: enabled }),
      }),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["governance-settings", appId] });
    },
    onError: (e: any) => setErrMsg(e?.message || "Failed to update 4-eyes setting"),
  });

  const submitMutation = useMutation({
    mutationFn: (version: number) =>
      apiFetch(`/api/v1/apps/${appId}/policies/${policyId}/versions/${version}/approval-requests`, {
        method: "POST",
        body: JSON.stringify({
          reason: reason.trim() || `Promote ${policyId} v${version}`,
          includeReplayImpact: true,
        }),
      }),
    onSuccess: () => {
      setReason("");
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["approval-requests", appId] });
    },
    onError: (e: any) => setErrMsg(e?.message || "Failed to submit approval request"),
  });

  const reviewMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "approve" | "reject" }) =>
      apiFetch(`/api/v1/apps/${appId}/approval-requests/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify({
          comment: action === "approve" ? "Approved via Admin Portal" : "Rejected via Admin Portal",
          autoActivate: action === "approve",
        }),
      }),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["approval-requests", appId] });
      onApproved?.();
    },
    onError: (e: any) => setErrMsg(e?.message || "Approval action failed"),
  });

  const enabled = settingsQuery.data?.requireFourEyesApproval ?? false;
  const pending = (approvalsQuery.data ?? []).filter((a) => a.status === "Pending");

  return (
    <div className="p-3 rounded-lg border border-slate-200 bg-slate-50 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {enabled ? (
            <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-slate-400 shrink-0" />
          )}
          <div>
            <div className="text-xs font-bold text-slate-800">
              4-Eyes Policy Approval {enabled ? "(Enabled)" : "(Optional — Off)"}
            </div>
            <div className="text-[11px] text-slate-500">
              {enabled
                ? "Direct activation is blocked; a second Admin must approve promotions."
                : "Admins can activate versions directly. Toggle ON to enforce separation of duties."}
            </div>
          </div>
        </div>
        {isAdmin && (
          <button
            type="button"
            disabled={toggleMutation.isPending}
            onClick={() => toggleMutation.mutate(!enabled)}
            className={`px-2.5 py-1 rounded text-[11px] font-semibold border transition ${
              enabled
                ? "bg-emerald-600 text-white border-emerald-700 hover:bg-emerald-700"
                : "bg-white text-slate-700 border-slate-300 hover:bg-slate-100"
            }`}
          >
            {enabled ? "Disable 4-Eyes" : "Enable 4-Eyes"}
          </button>
        )}
      </div>

      {errMsg && (
        <div className="text-[11px] text-rose-700 bg-rose-50 border border-rose-200 rounded px-2.5 py-1.5">
          {errMsg}
        </div>
      )}

      {enabled && selectedVersion != null && (
        <div className="flex items-center gap-2 pt-1 border-t border-slate-200">
          <input
            type="text"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={`Reason to promote ${policyId} v${selectedVersion}...`}
            className="flex-1 px-2.5 py-1 text-xs border border-slate-300 rounded bg-white"
          />
          <button
            type="button"
            disabled={submitMutation.isPending}
            onClick={() => submitMutation.mutate(selectedVersion)}
            className="px-2.5 py-1 rounded text-xs font-semibold bg-indigo-600 text-white hover:bg-indigo-700"
          >
            Request Approval (v{selectedVersion})
          </button>
        </div>
      )}

      {pending.length > 0 && (
        <div className="space-y-1.5 pt-1 border-t border-slate-200">
          <div className="text-[10px] font-bold uppercase tracking-wider text-amber-700">
            Pending Approvals ({pending.length})
          </div>
          {pending.map((req) => {
            const isSelf =
              !!currentUser &&
              req.requestedBy.toLowerCase() === currentUser.toLowerCase();
            return (
              <div
                key={req.approvalId}
                className="flex items-center justify-between gap-2 p-2 rounded bg-white border border-amber-200 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-slate-800 truncate">
                    {req.policyId} v{req.targetVersion} · by <span className="font-mono">{req.requestedBy}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 truncate">
                    {req.reason || "No reason provided"}
                    {req.replayImpact && (
                      <span className="ml-2 text-indigo-700 font-mono">
                        (Replay: {req.replayImpact.allowToDenyCount} Allow→Deny, {req.replayImpact.denyToAllowCount} Deny→Allow)
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  {onInspectDiff && (
                    <button
                      type="button"
                      onClick={() => onInspectDiff(req.policyId, req.targetVersion)}
                      title="Open Visual Rule Diff vs Active Version"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-semibold bg-indigo-50 text-indigo-700 border border-indigo-200 hover:bg-indigo-100"
                    >
                      <GitCompare className="w-3 h-3" /> Review Diff
                    </button>
                  )}
                  {isAdmin && (
                    <>
                      <button
                        type="button"
                        disabled={isSelf || reviewMutation.isPending}
                        title={isSelf ? "4-eyes rule: requester cannot approve own promotion" : "Approve & Activate"}
                        onClick={() => reviewMutation.mutate({ id: req.approvalId, action: "approve" })}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-semibold bg-emerald-600 text-white hover:bg-emerald-700 disabled:opacity-40"
                      >
                        <CheckCircle2 className="w-3 h-3" /> Approve
                      </button>
                      <button
                        type="button"
                        disabled={reviewMutation.isPending}
                        onClick={() => reviewMutation.mutate({ id: req.approvalId, action: "reject" })}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-semibold bg-rose-600 text-white hover:bg-rose-700"
                      >
                        <XCircle className="w-3 h-3" /> Reject
                      </button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
