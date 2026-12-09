import React, { useState } from "react";
import QRCode from "qrcode";
import {
  ShieldCheck,
  Lock,
  KeyRound,
  LogIn,
  Globe,
  UserPlus,
  ArrowRight,
  ArrowLeft,
  Smartphone,
  Copy,
  Check,
  Download
} from "lucide-react";
import {
  AuthBootstrapStatusDto,
  AuthenticatedUserDto,
  ConfirmTwoFactorResponse,
  EnrollTwoFactorResponse,
  LoginResponse
} from "../cedar";

interface Props {
  status: AuthBootstrapStatusDto;
  apiBase: string;
  appTitle: string;
  onAuthenticated: (user: AuthenticatedUserDto) => void;
}

type AuthMode =
  | "login"
  | "register-account"
  | "register-org"
  | "mfa"
  | "mfa-offer"
  | "mfa-setup"
  | "mfa-recovery";

function downloadRecoveryCodesFile(user: AuthenticatedUserDto, codes: string[]) {
  const lines = [
    "Sentinel Access Control (v2) — Two-Factor Authentication Recovery Codes",
    "===========================================================",
    `Organization : ${user.orgName}`,
    `User         : ${user.displayName} (${user.userId})`,
    `Email        : ${user.email}`,
    `Generated    : ${new Date().toISOString()}`,
    "",
    "Store these one-time recovery codes in a safe place (e.g., password manager).",
    "Each code can be used once if you lose access to your authenticator app:",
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
}

export const AuthGate: React.FC<Props> = ({ status, apiBase, appTitle, onAuthenticated }) => {
  const [mode, setMode] = useState<AuthMode>("login");

  // Login + 2FA challenge state
  const [identifier, setIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");

  // 2-step Registration state
  const [email, setEmail] = useState("");
  const [userId, setUserId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [orgName, setOrgName] = useState("");

  // Optional Onboarding MFA enrollment state
  const [pendingUser, setPendingUser] = useState<AuthenticatedUserDto | null>(null);
  const [enrollment, setEnrollment] = useState<EnrollTwoFactorResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [setupVerifyCode, setSetupVerifyCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [downloadedCodes, setDownloadedCodes] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const dismissKey = (uid: string) => `sentinel_mfa_prompt_dismissed_${uid}`;

  const enterOptionalMfaOrComplete = (user: AuthenticatedUserDto, forceOffer: boolean) => {
    if (!user.totpEnabled && (forceOffer || !localStorage.getItem(dismissKey(user.userId)))) {
      setPendingUser(user);
      setMode("mfa-offer");
      return;
    }
    onAuthenticated(user);
  };

  const handleSkipMfaOnboarding = () => {
    if (pendingUser) {
      localStorage.setItem(dismissKey(pendingUser.userId), "1");
      onAuthenticated(pendingUser);
    }
  };

  const handleStartMfaSetup = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/2fa/enroll`, {
        method: "POST",
        credentials: "include"
      });
      const data: EnrollTwoFactorResponse & { detail?: string; title?: string } = await res.json().catch(() => ({} as any));
      if (!res.ok) throw new Error(data.detail || data.title || "Failed to initialize 2FA setup");
      setEnrollment(data);
      const qr = await QRCode.toDataURL(data.otpAuthUri, { width: 196, margin: 1 });
      setQrDataUrl(qr);
      setMode("mfa-setup");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmMfaSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/2fa/confirm`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: setupVerifyCode })
      });
      const data: ConfirmTwoFactorResponse & { detail?: string; title?: string } = await res.json().catch(() => ({} as any));
      if (!res.ok) throw new Error(data.detail || data.title || "Invalid 6-digit authenticator code");
      setRecoveryCodes(data.recoveryCodes);
      setSetupVerifyCode("");
      setMode("mfa-recovery");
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
        setMode("mfa");
      } else if (data.authenticated && data.user) {
        enterOptionalMfaOrComplete(data.user, false);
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

  const handleStep1Continue = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (regPassword.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }
    if (!orgName.trim()) {
      const domain = email.includes("@") ? email.split("@")[1].split(".")[0] : displayName;
      setOrgName(domain ? `${domain.charAt(0).toUpperCase() + domain.slice(1)} Workspace` : `${displayName}'s Workspace`);
    }
    setMode("register-org");
  };

  const handleCompleteRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/auth/register`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgName: orgName.trim(),
          userId: userId.trim(),
          email: email.trim(),
          displayName: displayName.trim(),
          password: regPassword
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.title || "Registration failed");
      if (data.user) enterOptionalMfaOrComplete(data.user, true);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const subtitle =
    mode === "login"
      ? "Sign in to your Sentinel account"
      : mode === "mfa"
      ? "Two-Factor Verification"
      : mode === "register-account"
      ? "Create your Sentinel account (Step 1 of 2)"
      : mode === "register-org"
      ? "Name your organization (Step 2 of 2)"
      : mode === "mfa-offer"
      ? "Optional Security Step — Two-Factor Authentication"
      : mode === "mfa-setup"
      ? "Scan QR Code with Your Authenticator App"
      : "Save Your One-Time Recovery Keys";

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white rounded-2xl shadow-2xl border border-slate-200 overflow-hidden">
        <div className="bg-slate-900 px-6 py-5 text-white flex items-center gap-3">
          <div className="p-2 rounded-xl bg-indigo-600/30 border border-indigo-400/30">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <h1 className="font-bold text-base tracking-tight">{appTitle}</h1>
            <p className="text-xs text-slate-400">{subtitle}</p>
          </div>
        </div>

        <div className="p-6 space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700 font-medium">
              {error}
            </div>
          )}

          {/* LOGIN VIEW */}
          {mode === "login" && (
            <div className="space-y-4">
              <form onSubmit={handleLogin} className="space-y-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Email or User ID</label>
                  <input
                    required
                    autoFocus
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="you@company.com or userid"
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

              {(status.oidcProviders.length > 0 || (status.samlProviders?.length ?? 0) > 0) && (
                <div className="pt-3 border-t border-slate-200 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 text-center">
                    Or continue with SSO
                  </div>
                  {status.oidcProviders.map((p) => (
                    <a
                      key={`oidc-${p.providerId}`}
                      href={`${apiBase}/api/v1/auth/oidc/${encodeURIComponent(p.providerId)}/start?returnUrl=${encodeURIComponent(window.location.pathname)}`}
                      className="w-full py-2 px-3 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-800 text-xs font-semibold inline-flex items-center justify-center gap-2"
                    >
                      <Globe className="w-4 h-4 text-indigo-600" />
                      {p.displayName} (OIDC)
                    </a>
                  ))}
                  {(status.samlProviders ?? []).map((p) => (
                    <a
                      key={`saml-${p.providerId}`}
                      href={`${apiBase}/api/v1/auth/saml/${encodeURIComponent(p.providerId)}/start?returnUrl=${encodeURIComponent(window.location.pathname)}`}
                      className="w-full py-2 px-3 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-800 text-xs font-semibold inline-flex items-center justify-center gap-2"
                    >
                      <Globe className="w-4 h-4 text-emerald-600" />
                      {p.displayName} (SAML 2.0)
                    </a>
                  ))}
                </div>
              )}

              <div className="pt-3 border-t border-slate-200 flex items-center justify-between">
                <span className="text-xs text-slate-500">New to Sentinel?</span>
                <button
                  type="button"
                  onClick={() => { setError(null); setMode("register-account"); }}
                  className="px-3 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 text-xs font-bold inline-flex items-center gap-1.5"
                >
                  <UserPlus className="w-3.5 h-3.5" /> Register
                </button>
              </div>
            </div>
          )}

          {/* REGISTER STEP 1: EMAIL, USER ID, PASSWORD */}
          {mode === "register-account" && (
            <form onSubmit={handleStep1Continue} className="space-y-3">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Email Address</label>
                <input
                  required
                  autoFocus
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">User ID</label>
                  <input
                    required
                    minLength={3}
                    value={userId}
                    onChange={(e) => setUserId(e.target.value)}
                    placeholder="e.g. alex_chen"
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Full Name</label>
                  <input
                    required
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Chen"
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Password (min 8 characters)</label>
                <input
                  required
                  type="password"
                  minLength={8}
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => { setError(null); setMode("login"); }}
                  className="px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-600 hover:bg-slate-50"
                >
                  Back to Sign In
                </button>
                <button
                  type="submit"
                  className="flex-1 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
                >
                  Continue <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </form>
          )}

          {/* REGISTER STEP 2: ORGANIZATION NAME */}
          {mode === "register-org" && (
            <form onSubmit={handleCompleteRegister} className="space-y-4">
              <div className="text-xs text-slate-600">
                Welcome, <strong className="text-slate-900">{displayName}</strong>! Give your organization a name to finish setting up your Sentinel account.
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Organization Name</label>
                <input
                  required
                  autoFocus
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="e.g. Acme Engineering"
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => { setError(null); setMode("register-account"); }}
                  className="px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-600 hover:bg-slate-50 inline-flex items-center gap-1"
                >
                  <ArrowLeft className="w-3.5 h-3.5" /> Back
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold"
                >
                  {busy ? "Setting Up Account..." : "Complete Registration"}
                </button>
              </div>
            </form>
          )}

          {/* OPTIONAL MFA ONBOARDING OFFER */}
          {mode === "mfa-offer" && pendingUser && (
            <div className="space-y-4">
              <div className="flex items-start gap-3 p-3.5 rounded-xl bg-indigo-50 border border-indigo-200">
                <Smartphone className="w-5 h-5 text-indigo-600 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <h2 className="text-xs font-bold text-slate-900">
                    Enable Two-Factor Authentication? (Optional)
                  </h2>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    Welcome, <strong>{pendingUser.displayName}</strong>. Add an extra layer of protection by linking an
                    authenticator app (Google Authenticator, Microsoft Authenticator, Authy, or 1Password) and saving
                    one-time recovery keys. You can also set this up later in <strong>Account Security &amp; 2FA</strong>.
                  </p>
                </div>
              </div>
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleStartMfaSetup}
                  className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
                >
                  <ShieldCheck className="w-4 h-4" />
                  {busy ? "Generating QR Code..." : "Yes, Enable 2FA Now"}
                </button>
                <button
                  type="button"
                  onClick={handleSkipMfaOnboarding}
                  className="w-full py-2 rounded-lg border border-slate-300 hover:bg-slate-50 text-slate-600 text-xs font-semibold"
                >
                  Skip for now — Go to Portal
                </button>
              </div>
            </div>
          )}

          {/* OPTIONAL MFA SETUP: QR CODE + MANUAL KEY + VERIFY */}
          {mode === "mfa-setup" && enrollment && (
            <form onSubmit={handleConfirmMfaSetup} className="space-y-3">
              <p className="text-xs text-slate-600">
                Scan this QR code with your authenticator app, or enter the manual Base32 key below:
              </p>
              {qrDataUrl && (
                <div className="flex justify-center bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <img src={qrDataUrl} alt="2FA QR Code" className="w-44 h-44" />
                </div>
              )}
              <div className="space-y-1">
                <div className="text-[11px] font-semibold text-slate-500">Manual Setup Key (Base32)</div>
                <div className="flex items-center gap-2 bg-slate-900 text-emerald-300 px-3 py-2 rounded-lg font-mono text-xs">
                  <span className="flex-1 select-all break-all">{enrollment.formattedManualKey}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      await navigator.clipboard.writeText(enrollment.manualEntryKey);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 2000);
                    }}
                    className="px-2 py-1 rounded bg-emerald-600 text-white font-sans text-[11px] inline-flex items-center gap-1 shrink-0"
                  >
                    {copiedKey ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    {copiedKey ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Enter 6-digit code from your app to confirm
                </label>
                <input
                  required
                  autoFocus
                  value={setupVerifyCode}
                  onChange={(e) => setSetupVerifyCode(e.target.value)}
                  placeholder="123456"
                  className="w-full px-3 py-2 text-center text-base font-mono tracking-widest border border-slate-300 rounded-lg"
                />
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={handleSkipMfaOnboarding}
                  className="px-3 py-2 text-xs font-semibold rounded-lg border border-slate-300 text-slate-600 hover:bg-slate-50"
                >
                  Skip for now
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-xs font-bold"
                >
                  {busy ? "Verifying..." : "Confirm & Enable 2FA"}
                </button>
              </div>
            </form>
          )}

          {/* OPTIONAL MFA RECOVERY CODES + DOWNLOAD */}
          {mode === "mfa-recovery" && pendingUser && (
            <div className="space-y-3">
              <div className="p-3 rounded-xl bg-amber-50 border border-amber-300 space-y-2.5">
                <div className="text-xs font-bold text-amber-900">
                  2FA Enabled! Download and save your one-time recovery keys:
                </div>
                <p className="text-[11px] text-amber-800">
                  Each key can be used once to sign in if you lose your authenticator device. These will not be shown again.
                </p>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] bg-white p-2.5 rounded-lg border border-amber-200 text-slate-800">
                  {recoveryCodes.map((c) => (
                    <div key={c} className="select-all">{c}</div>
                  ))}
                </div>
                <div className="flex gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      downloadRecoveryCodesFile(pendingUser, recoveryCodes);
                      setDownloadedCodes(true);
                    }}
                    className="flex-1 py-2 px-3 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" />
                    {downloadedCodes ? "Downloaded (.txt)" : "Download Keys (.txt)"}
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await navigator.clipboard.writeText(recoveryCodes.join("\n"));
                      setCopiedCodes(true);
                      setTimeout(() => setCopiedCodes(false), 2000);
                    }}
                    className="px-3 py-2 rounded-lg border border-amber-400 bg-white hover:bg-amber-50 text-amber-900 text-xs font-semibold inline-flex items-center gap-1"
                  >
                    {copiedCodes ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedCodes ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onAuthenticated({ ...pendingUser, totpEnabled: true })}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
              >
                Continue to {appTitle} <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* 2FA CHALLENGE VIEW */}
          {mode === "mfa" && (
            <form onSubmit={handleVerify2fa} className="space-y-4">
              <div className="flex items-center gap-2 text-slate-800">
                <KeyRound className="w-5 h-5 text-indigo-600" />
                <div>
                  <h2 className="text-sm font-bold">Two-Factor Authentication</h2>
                  <p className="text-xs text-slate-500">
                    Enter the 6-digit code from your authenticator app or a recovery code.
                  </p>
                </div>
              </div>
              <input
                required
                autoFocus
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456 or recovery key"
                className="w-full px-3 py-2.5 text-center text-base font-mono tracking-widest border border-slate-300 rounded-lg"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => { setMfaToken(null); setMfaCode(""); setError(null); setMode("login"); }}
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
          )}

          <div className="flex items-center gap-1.5 text-[11px] text-slate-400 justify-center pt-1">
            <Lock className="w-3 h-3" /> Secured by Sentinel
          </div>
        </div>
      </div>
    </div>
  );
};
