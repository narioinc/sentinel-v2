import React, { useState, useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, Activity, Globe, Radio, KeyRound, LogOut, Lock } from "lucide-react";
import { ServiceHealthTab } from "./components/ServiceHealthTab";
import { GlobalAuditTab } from "./components/GlobalAuditTab";
import { OtelDiagnosticsTab } from "./components/OtelDiagnosticsTab";

const STORAGE_KEY = "sentinel_service_admin_key";

export default function App() {
  const queryClient = useQueryClient();
  const [adminKey, setAdminKey] = useState<string>(() => sessionStorage.getItem(STORAGE_KEY) ?? "");
  const [inputKey, setInputKey] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [tab, setTab] = useState<"health" | "audit" | "otel">("health");

  const apiFetch = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const headers = new Headers(init?.headers ?? {});
      if (adminKey) headers.set("X-Platform-Admin-Key", adminKey);
      if (!headers.has("Content-Type") && init?.body) headers.set("Content-Type", "application/json");

      const res = await fetch(path, { ...init, headers, credentials: "omit" });
      if (res.status === 401 || res.status === 403) {
        sessionStorage.removeItem(STORAGE_KEY);
        setAdminKey("");
        throw new Error("Service Admin Key rejected (401/403).");
      }
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `HTTP ${res.status}`);
      }
      return res.json();
    },
    [adminKey]
  );

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    const candidate = inputKey.trim();
    if (!candidate) return;
    setVerifying(true);
    setAuthError(null);
    try {
      const res = await fetch("/api/v1/admin/health/components", {
        headers: { "X-Platform-Admin-Key": candidate },
        credentials: "omit"
      });
      if (!res.ok) {
        setAuthError("Invalid Sentinel Service Admin Key.");
        return;
      }
      sessionStorage.setItem(STORAGE_KEY, candidate);
      setAdminKey(candidate);
      setInputKey("");
    } catch {
      setAuthError("Unable to reach Sentinel Control Plane API.");
    } finally {
      setVerifying(false);
    }
  };

  if (!adminKey) {
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-5">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center">
              <ShieldAlert className="w-5 h-5 text-amber-400" />
            </div>
            <div>
              <h1 className="text-base font-bold text-white">Sentinel Service Admin Portal</h1>
              <p className="text-xs text-slate-400">Operator-only telemetry, global audit &amp; OpenTelemetry</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                Platform Service Admin Key (<span className="font-mono text-amber-300">X-Platform-Admin-Key</span>)
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  type="password"
                  value={inputKey}
                  onChange={(e) => setInputKey(e.target.value)}
                  placeholder="Enter Sentinel service admin key..."
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-sm text-white focus:outline-none focus:border-amber-500"
                  autoFocus
                />
              </div>
            </div>

            {authError && (
              <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
                {authError}
              </div>
            )}

            <button
              type="submit"
              disabled={verifying || !inputKey.trim()}
              className="w-full py-2.5 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-xs transition"
            >
              {verifying ? "Verifying Service Key..." : "Authenticate as Service Operator"}
            </button>
          </form>

          <div className="text-[11px] text-slate-500 flex items-center gap-1.5 pt-2 border-t border-slate-800">
            <Lock className="w-3.5 h-3.5 text-slate-500" />
            Strictly isolated from customer organization accounts.
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      <header className="h-14 bg-slate-900 border-b border-slate-800 px-6 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <ShieldAlert className="w-6 h-6 text-amber-400" />
          <span className="font-bold tracking-tight text-base text-white">Sentinel Service Admin</span>
          <span className="text-[10px] uppercase tracking-wider font-bold px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
            Operator Plane
          </span>

          <nav className="flex items-center gap-1 ml-4 bg-slate-950 p-1 rounded-lg border border-slate-800">
            <button
              onClick={() => setTab("health")}
              className={`px-3 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                tab === "health" ? "bg-emerald-600 text-white" : "text-slate-400 hover:text-white"
              }`}
            >
              <Activity className="w-3.5 h-3.5" /> Service Health
            </button>
            <button
              onClick={() => setTab("audit")}
              className={`px-3 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                tab === "audit" ? "bg-indigo-600 text-white" : "text-slate-400 hover:text-white"
              }`}
            >
              <Globe className="w-3.5 h-3.5" /> Global Audit Trail
            </button>
            <button
              onClick={() => setTab("otel")}
              className={`px-3 py-1 text-xs font-semibold rounded flex items-center gap-1.5 ${
                tab === "otel" ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-white"
              }`}
            >
              <Radio className="w-3.5 h-3.5" /> OpenTelemetry
            </button>
          </nav>
        </div>

        <button
          onClick={() => {
            sessionStorage.removeItem(STORAGE_KEY);
            queryClient.clear();
            setAdminKey("");
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 border border-slate-700"
        >
          <LogOut className="w-3.5 h-3.5" /> Sign Out
        </button>
      </header>

      {tab === "health" && <ServiceHealthTab apiFetch={apiFetch} />}
      {tab === "audit" && <GlobalAuditTab apiFetch={apiFetch} />}
      {tab === "otel" && <OtelDiagnosticsTab apiFetch={apiFetch} />}
    </div>
  );
}
