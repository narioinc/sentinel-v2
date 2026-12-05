import React, { useState } from "react";
import { ShieldCheck, Lock, KeyRound, LogIn, Globe, UserPlus, ArrowRight, ArrowLeft } from "lucide-react";

export interface PlaygroundAuthStatus {
  initialized: boolean;
  orgName?: string;
  oidcProviders: { providerId: string; displayName: string; providerType: string }[];
}

export interface PlaygroundUser {
  userId: string;
  orgName: string;
  displayName: string;
  email: string;
  role: "Admin" | "Developer";
}

interface Props {
  status: PlaygroundAuthStatus;
  apiBase: string;
  onAuthenticated: (user: PlaygroundUser) => void;
}

export const PlaygroundAuthGate: React.FC<Props> = ({ status, apiBase, onAuthenticated }) => {
  const [mode, setMode] = useState<"login" | "register-account" | "register-org" | "mfa">("login");

  const [identifier, setIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  const [email, setEmail] = useState("");
  const [userId, setUserId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [orgName, setOrgName] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const postAuth = async (path: string, body: Record<string, unknown>) => {
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}${path}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.title || "Authentication failed");
      if (data.mfaRequired && data.mfaChallengeToken) {
        setMfaToken(data.mfaChallengeToken);
        setMode("mfa");
      } else if (data.authenticated && data.user) {
        onAuthenticated(data.user);
      }
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white rounded-2xl shadow-2xl border border-slate-200 overflow-hidden">
        <div className="bg-slate-900 px-6 py-5 text-white flex items-center gap-3">
          <ShieldCheck className="w-6 h-6 text-emerald-400" />
          <div>
            <h1 className="font-bold text-base">Sentinel Policy Playground</h1>
            <p className="text-xs text-slate-400">
              {mode === "login"
                ? "Sign in to your Sentinel account"
                : mode === "mfa"
                ? "Two-Factor Verification"
                : mode === "register-account"
                ? "Create your Sentinel account (Step 1 of 2)"
                : "Name your organization (Step 2 of 2)"}
            </p>
          </div>
        </div>
        <div className="p-6 space-y-4">
          {error && <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{error}</div>}

          {mode === "login" && (
            <div className="space-y-4">
              <form onSubmit={(e) => { e.preventDefault(); postAuth("/api/v1/auth/login", { identifier, password: loginPassword }); }} className="space-y-3">
                <input required autoFocus value={identifier} onChange={(e) => setIdentifier(e.target.value)} placeholder="Email or User ID" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
                <input required type="password" value={loginPassword} onChange={(e) => setLoginPassword(e.target.value)} placeholder="Password" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
                <button type="submit" disabled={busy} className="w-full py-2.5 rounded-lg bg-indigo-600 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5">
                  <LogIn className="w-4 h-4" /> {busy ? "Signing In..." : "Sign In"}
                </button>
              </form>
              {status.oidcProviders.length > 0 && (
                <div className="pt-3 border-t border-slate-200 space-y-2">
                  {status.oidcProviders.map((p) => (
                    <a key={p.providerId} href={`${apiBase}/api/v1/auth/oidc/${encodeURIComponent(p.providerId)}/start?returnUrl=${encodeURIComponent(window.location.pathname)}`} className="w-full py-2 px-3 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-800 text-xs font-semibold inline-flex items-center justify-center gap-2">
                      <Globe className="w-4 h-4 text-indigo-600" /> {p.displayName}
                    </a>
                  ))}
                </div>
              )}
              <div className="pt-3 border-t border-slate-200 flex items-center justify-between">
                <span className="text-xs text-slate-500">New to Sentinel?</span>
                <button type="button" onClick={() => { setError(null); setMode("register-account"); }} className="px-3 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 text-xs font-bold inline-flex items-center gap-1.5">
                  <UserPlus className="w-3.5 h-3.5" /> Register
                </button>
              </div>
            </div>
          )}

          {mode === "register-account" && (
            <form onSubmit={(e) => {
              e.preventDefault();
              setError(null);
              if (!orgName.trim()) {
                const domain = email.includes("@") ? email.split("@")[1].split(".")[0] : displayName;
                setOrgName(domain ? `${domain.charAt(0).toUpperCase() + domain.slice(1)} Workspace` : `${displayName}'s Workspace`);
              }
              setMode("register-org");
            }} className="space-y-3">
              <input required autoFocus type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email Address" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <div className="grid grid-cols-2 gap-2">
                <input required minLength={3} value={userId} onChange={(e) => setUserId(e.target.value)} placeholder="User ID" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
                <input required value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Full Name" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              </div>
              <input required type="password" minLength={8} value={regPassword} onChange={(e) => setRegPassword(e.target.value)} placeholder="Password (min 8 chars)" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <div className="flex gap-2">
                <button type="button" onClick={() => { setError(null); setMode("login"); }} className="px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-600">Back</button>
                <button type="submit" className="flex-1 py-2.5 rounded-lg bg-indigo-600 text-white text-xs font-bold inline-flex items-center justify-center gap-1">Continue <ArrowRight className="w-4 h-4" /></button>
              </div>
            </form>
          )}

          {mode === "register-org" && (
            <form onSubmit={(e) => { e.preventDefault(); postAuth("/api/v1/auth/register", { orgName: orgName.trim(), userId: userId.trim(), email: email.trim(), displayName: displayName.trim(), password: regPassword }); }} className="space-y-3">
              <p className="text-xs text-slate-600">Give your organization a name to finish registration.</p>
              <input required autoFocus value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Organization Name" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <div className="flex gap-2">
                <button type="button" onClick={() => { setError(null); setMode("register-account"); }} className="px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-600 inline-flex items-center gap-1"><ArrowLeft className="w-3.5 h-3.5" /> Back</button>
                <button type="submit" disabled={busy} className="flex-1 py-2.5 rounded-lg bg-indigo-600 text-white text-xs font-bold">{busy ? "Setting Up..." : "Complete Registration"}</button>
              </div>
            </form>
          )}

          {mode === "mfa" && (
            <form onSubmit={(e) => { e.preventDefault(); postAuth("/api/v1/auth/login/2fa", { mfaChallengeToken: mfaToken, code: mfaCode }); }} className="space-y-3">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-800"><KeyRound className="w-4 h-4 text-indigo-600" /> Enter 6-digit Authenticator Code or Recovery Code</div>
              <input required autoFocus value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="123456" className="w-full px-3 py-2.5 text-center text-base font-mono tracking-widest border border-slate-300 rounded-lg" />
              <button type="submit" disabled={busy} className="w-full py-2 rounded-lg bg-indigo-600 text-white text-xs font-bold">{busy ? "Verifying..." : "Verify & Sign In"}</button>
            </form>
          )}

          <div className="flex items-center gap-1.5 text-[11px] text-slate-400 justify-center">
            <Lock className="w-3 h-3" /> Secured by Sentinel
          </div>
        </div>
      </div>
    </div>
  );
};
