import React, { useState } from "react";
import { ShieldCheck, Lock, KeyRound, Building2, LogIn, Globe } from "lucide-react";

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
  const [orgName, setOrgName] = useState("Acme Sentinel Organization");
  const [userId, setUserId] = useState("admin");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("Organization Admin");
  const [password, setPassword] = useState("");

  const [identifier, setIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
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
      if (data.mfaRequired && data.mfaChallengeToken) setMfaToken(data.mfaChallengeToken);
      else if (data.authenticated && data.user) onAuthenticated(data.user);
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
              {status.initialized ? `${status.orgName ?? "Sentinel"} — Sign in to continue` : "First-Run Organization Setup"}
            </p>
          </div>
        </div>
        <div className="p-6 space-y-4">
          {error && <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{error}</div>}

          {!status.initialized ? (
            <form onSubmit={(e) => { e.preventDefault(); postAuth("/api/v1/auth/bootstrap", { orgName, userId, email, displayName, password }); }} className="space-y-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-700 bg-indigo-50 px-3 py-2 rounded-lg">
                <Building2 className="w-4 h-4 shrink-0" /> Create Sentinel Organization &amp; Initial Admin
              </div>
              <input required value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Organization Name" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <div className="grid grid-cols-2 gap-2">
                <input required value={userId} onChange={(e) => setUserId(e.target.value)} placeholder="Admin User ID" className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg" />
                <input required value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Display Name" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              </div>
              <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Admin Email" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <input required type="password" minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (min 8 chars)" className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg" />
              <button type="submit" disabled={busy} className="w-full py-2.5 rounded-lg bg-indigo-600 text-white text-xs font-bold">
                {busy ? "Creating..." : "Create Organization & Sign In"}
              </button>
            </form>
          ) : mfaToken ? (
            <form onSubmit={(e) => { e.preventDefault(); postAuth("/api/v1/auth/login/2fa", { mfaChallengeToken: mfaToken, code: mfaCode }); }} className="space-y-3">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-800"><KeyRound className="w-4 h-4 text-indigo-600" /> Enter 6-digit Authenticator Code or Recovery Code</div>
              <input required autoFocus value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="123456" className="w-full px-3 py-2.5 text-center text-base font-mono tracking-widest border border-slate-300 rounded-lg" />
              <button type="submit" disabled={busy} className="w-full py-2 rounded-lg bg-indigo-600 text-white text-xs font-bold">{busy ? "Verifying..." : "Verify & Sign In"}</button>
            </form>
          ) : (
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
              <div className="flex items-center gap-1.5 text-[11px] text-slate-400 justify-center">
                <Lock className="w-3 h-3" /> Protected by Sentinel Authentication
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
