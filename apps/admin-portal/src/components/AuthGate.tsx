import React, { useState } from "react";
import { ShieldCheck, Lock, KeyRound, Building2, LogIn, Globe } from "lucide-react";
import { AuthBootstrapStatusDto, AuthenticatedUserDto, LoginResponse } from "../cedar";

interface Props {
  status: AuthBootstrapStatusDto;
  apiBase: string;
  appTitle: string;
  onAuthenticated: (user: AuthenticatedUserDto) => void;
}

export const AuthGate: React.FC<Props> = ({ status, apiBase, appTitle, onAuthenticated }) => {
  // Bootstrap state
  const [orgName, setOrgName] = useState("Acme Sentinel Organization");
  const [userId, setUserId] = useState("admin");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("Organization Admin");
  const [password, setPassword] = useState("");

  // Login + 2FA state
  const [identifier, setIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/bootstrap`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ orgName, userId, email, displayName, password })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.title || "Bootstrap failed");
      if (data.user) onAuthenticated(data.user);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/login`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier, password: loginPassword })
      });
      const data: LoginResponse & { detail?: string; title?: string } = await res.json().catch(() => ({} as any));
      if (!res.ok) throw new Error(data.detail || data.title || "Invalid credentials");
      if (data.mfaRequired && data.mfaChallengeToken) {
        setMfaToken(data.mfaChallengeToken);
      } else if (data.authenticated && data.user) {
        onAuthenticated(data.user);
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaToken) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/login/2fa`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mfaChallengeToken: mfaToken, code: mfaCode })
      });
      const data: LoginResponse & { detail?: string; title?: string } = await res.json().catch(() => ({} as any));
      if (!res.ok) throw new Error(data.detail || data.title || "Invalid 2FA code");
      if (data.authenticated && data.user) onAuthenticated(data.user);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white rounded-2xl shadow-2xl border border-slate-200 overflow-hidden">
        <div className="bg-slate-900 px-6 py-5 text-white flex items-center gap-3">
          <div className="p-2 rounded-xl bg-indigo-600/30 border border-indigo-400/30">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <h1 className="font-bold text-base tracking-tight">{appTitle}</h1>
            <p className="text-xs text-slate-400">
              {status.initialized
                ? `${status.orgName ?? "Sentinel Organization"} — Authenticated Access`
                : "First-Run Setup: Create Sentinel Organization & Initial Admin"}
            </p>
          </div>
        </div>

        <div className="p-6 space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700 font-medium">
              {error}
            </div>
          )}

          {!status.initialized ? (
            <form onSubmit={handleBootstrap} className="space-y-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-700 bg-indigo-50 px-3 py-2 rounded-lg">
                <Building2 className="w-4 h-4 shrink-0" />
                The first user creates the Sentinel Organization and becomes its initial Admin.
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Organization Name</label>
                <input
                  required
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Admin User ID</label>
                  <input
                    required
                    value={userId}
                    onChange={(e) => setUserId(e.target.value)}
                    placeholder="e.g. admin"
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Display Name</label>
                  <input
                    required
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Admin Email</label>
                <input
                  required
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@company.com"
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Password (min 8 chars)</label>
                <input
                  required
                  type="password"
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold"
              >
                {busy ? "Creating Organization..." : "Create Organization & Sign In"}
              </button>
            </form>
          ) : mfaToken ? (
            <form onSubmit={handleVerify2fa} className="space-y-4">
              <div className="flex items-center gap-2 text-slate-800">
                <KeyRound className="w-5 h-5 text-indigo-600" />
                <div>
                  <h2 className="text-sm font-bold">Two-Factor Authentication</h2>
                  <p className="text-xs text-slate-500">
                    Enter the 6-digit code from your authenticator app or a single-use recovery code.
                  </p>
                </div>
              </div>
              <input
                required
                autoFocus
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456 or ABCD-1234"
                className="w-full px-3 py-2.5 text-center text-base font-mono tracking-widest border border-slate-300 rounded-lg"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => { setMfaToken(null); setMfaCode(""); setError(null); }}
                  className="px-3 py-2 text-xs font-semibold rounded-lg border border-slate-300 text-slate-600"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold"
                >
                  {busy ? "Verifying..." : "Verify & Sign In"}
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <form onSubmit={handleLogin} className="space-y-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Email or User ID</label>
                  <input
                    required
                    autoFocus
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="admin@company.com or admin"
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Password</label>
                  <input
                    required
                    type="password"
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
                >
                  <LogIn className="w-4 h-4" />
                  {busy ? "Signing In..." : "Sign In"}
                </button>
              </form>

              {status.oidcProviders.length > 0 && (
                <div className="pt-3 border-t border-slate-200 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 text-center">
                    Or sign in with Federated SSO
                  </div>
                  {status.oidcProviders.map((p) => (
                    <a
                      key={p.providerId}
                      href={`${apiBase}/api/v1/auth/oidc/${encodeURIComponent(p.providerId)}/start?returnUrl=${encodeURIComponent(window.location.pathname)}`}
                      className="w-full py-2 px-3 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-800 text-xs font-semibold inline-flex items-center justify-center gap-2"
                    >
                      <Globe className="w-4 h-4 text-indigo-600" />
                      {p.displayName} ({p.providerType})
                    </a>
                  ))}
                </div>
              )}

              <div className="flex items-center gap-1.5 text-[11px] text-slate-400 justify-center pt-1">
                <Lock className="w-3 h-3" /> Protected by Sentinel Org Identity &amp; Access Policies
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
