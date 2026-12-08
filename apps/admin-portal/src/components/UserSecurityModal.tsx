import React, { useState } from "react";
import QRCode from "qrcode";
import { ShieldCheck, Copy, Check, X, Smartphone, Lock, Download } from "lucide-react";
import { AuthenticatedUserDto, ConfirmTwoFactorResponse, EnrollTwoFactorResponse } from "../cedar";

interface Props {
  user: AuthenticatedUserDto;
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
  onClose: () => void;
  onUserUpdated: () => void;
}

export const UserSecurityModal: React.FC<Props> = ({ user, apiFetch, onClose, onUserUpdated }) => {
  const [enrollment, setEnrollment] = useState<EnrollTwoFactorResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);

  const downloadRecoveryCodes = (codes: string[]) => {
    const lines = [
      "Sentinel Access Control (v2) — Two-Factor Authentication Recovery Codes",
      "===========================================================",
      `Organization : ${user.orgName}`,
      `User         : ${user.displayName} (${user.userId})`,
      `Email        : ${user.email}`,
      `Generated    : ${new Date().toISOString()}`,
      "",
      "Store these one-time recovery codes in a safe place.",
      "",
      ...codes.map((c, idx) => `  ${idx + 1}. ${c}`),
      ""
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-recovery-codes-${user.userId}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  const [currPw, setCurrPw] = useState("");
  const [newPw, setNewPw] = useState("");

  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const startEnroll = async () => {
    setErr(null);
    setMsg(null);
    try {
      const res = await apiFetch<EnrollTwoFactorResponse>("/api/v1/auth/2fa/enroll", { method: "POST" });
      setEnrollment(res);
      const dataUrl = await QRCode.toDataURL(res.otpAuthUri, { width: 196, margin: 1 });
      setQrDataUrl(dataUrl);
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const confirmEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const res = await apiFetch<ConfirmTwoFactorResponse>("/api/v1/auth/2fa/confirm", {
        method: "POST",
        body: JSON.stringify({ code: verifyCode })
      });
      setRecoveryCodes(res.recoveryCodes);
      setEnrollment(null);
      setQrDataUrl(null);
      setVerifyCode("");
      onUserUpdated();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const disable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await apiFetch<void>("/api/v1/auth/2fa/disable", {
        method: "POST",
        body: JSON.stringify({ currentPassword: disablePassword, code: disableCode })
      });
      setDisablePassword("");
      setDisableCode("");
      setMsg("Two-Factor Authentication disabled.");
      onUserUpdated();
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await apiFetch<void>("/api/v1/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ currentPassword: currPw, newPassword: newPw })
      });
      setCurrPw("");
      setNewPw("");
      setMsg("Password updated successfully.");
    } catch (e: any) {
      setErr(e.message);
    }
  };

  return (
    <div className="fixed inset-0 bg-slate-900/60 flex items-center justify-center z-50 p-4">
      <div className="bg-white rounded-2xl max-w-lg w-full p-6 space-y-5 shadow-2xl max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-indigo-600" />
            <div>
              <h3 className="text-sm font-bold text-slate-900">Account Security &amp; 2FA</h3>
              <p className="text-xs text-slate-500">
                {user.displayName} ({user.email}) · <span className="font-semibold">{user.role}</span>
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-700"><X className="w-4 h-4" /></button>
        </div>

        {err && <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{err}</div>}
        {msg && <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-700">{msg}</div>}

        {/* 2FA Section */}
        <div className="p-4 rounded-xl border border-slate-200 bg-slate-50 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Smartphone className="w-4 h-4 text-indigo-600" />
              <span className="text-xs font-bold text-slate-800">Authenticator App 2FA (Optional TOTP)</span>
            </div>
            <span className={`px-2 py-0.5 text-[10px] font-bold rounded-full ${user.totpEnabled ? "bg-emerald-100 text-emerald-800" : "bg-slate-200 text-slate-600"}`}>
              {user.totpEnabled ? "ENABLED" : "DISABLED"}
            </span>
          </div>

          {recoveryCodes && (
            <div className="p-3 rounded-lg bg-amber-50 border border-amber-300 space-y-2.5">
              <div className="text-xs font-bold text-amber-900">2FA Enabled! Save or download these one-time recovery codes now:</div>
              <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] bg-white p-2.5 rounded border border-amber-200">
                {recoveryCodes.map((c) => <div key={c} className="select-all">{c}</div>)}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => downloadRecoveryCodes(recoveryCodes)}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-bold inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" /> Download Keys (.txt)
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(recoveryCodes.join("\n"));
                    setCopiedCodes(true);
                    setTimeout(() => setCopiedCodes(false), 2000);
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-amber-400 bg-white text-amber-900 text-xs font-semibold inline-flex items-center gap-1"
                >
                  {copiedCodes ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copiedCodes ? "Copied" : "Copy All"}
                </button>
                <button type="button" onClick={() => setRecoveryCodes(null)} className="ml-auto text-xs font-semibold text-amber-800 underline">
                  Done
                </button>
              </div>
            </div>
          )}

          {!user.totpEnabled && !enrollment && (
            <button
              onClick={startEnroll}
              className="px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold"
            >
              Set Up Authenticator App (QR Code or Manual Key)
            </button>
          )}

          {enrollment && (
            <form onSubmit={confirmEnroll} className="space-y-3">
              <p className="text-xs text-slate-600">
                Scan this QR code with Google Authenticator, Microsoft Authenticator, Authy, or 1Password — or enter the manual key below:
              </p>
              {qrDataUrl && (
                <div className="flex justify-center bg-white p-3 rounded-lg border border-slate-200">
                  <img src={qrDataUrl} alt="2FA QR Code" className="w-44 h-44" />
                </div>
              )}
              <div className="space-y-1">
                <div className="text-[11px] font-semibold text-slate-500">Manual Setup Key (Base32)</div>
                <div className="flex items-center gap-2 bg-slate-900 text-emerald-300 px-3 py-2 rounded-lg font-mono text-xs">
                  <span className="flex-1 select-all">{enrollment.formattedManualKey}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      await navigator.clipboard.writeText(enrollment.manualEntryKey);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 2000);
                    }}
                    className="px-2 py-1 rounded bg-emerald-600 text-white font-sans text-[11px] inline-flex items-center gap-1"
                  >
                    {copiedKey ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    {copiedKey ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <input
                  required
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value)}
                  placeholder="Enter 6-digit code to verify"
                  className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg bg-white"
                />
                <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold">
                  Confirm &amp; Enable
                </button>
              </div>
            </form>
          )}

          {user.totpEnabled && (
            <form onSubmit={disable2fa} className="space-y-2 pt-2 border-t border-slate-200">
              <div className="text-[11px] font-semibold text-slate-600">Disable Two-Factor Authentication</div>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  className="px-2.5 py-1.5 text-xs border border-slate-300 rounded bg-white"
                />
                <input
                  required
                  placeholder="6-digit TOTP code"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  className="px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded bg-white"
                />
              </div>
              <button type="submit" className="px-3 py-1.5 rounded-lg border border-rose-300 text-rose-700 hover:bg-rose-50 text-xs font-semibold">
                Disable 2FA
              </button>
            </form>
          )}
        </div>

        {/* Change Password (local accounts) */}
        {user.authProvider === "local" && (
          <form onSubmit={changePassword} className="p-4 rounded-xl border border-slate-200 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-800">
              <Lock className="w-4 h-4 text-slate-600" /> Change Password
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                type="password"
                placeholder="Current password"
                value={currPw}
                onChange={(e) => setCurrPw(e.target.value)}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg"
              />
              <input
                required
                type="password"
                minLength={8}
                placeholder="New password (min 8 chars)"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg"
              />
            </div>
            <button type="submit" className="px-3 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-semibold">
              Update Password
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
