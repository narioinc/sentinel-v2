import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Key,
  Plus,
  Copy,
  Check,
  ShieldAlert,
  Trash2,
  SlidersHorizontal,
  Database,
  Clock,
  ShieldCheck,
  X
} from "lucide-react";
import {
  AppKeyMetadataDto,
  AppKeyPolicyDto,
  AppKeyPolicyStatementDto,
  CreateAppKeyResponse
} from "../cedar";

interface Props {
  appId: string;
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

const ALL_RESOURCES = ["authorize", "policies", "tenants", "entities", "roles", "audit", "keys", "*"];
const ALL_ACTIONS = ["check", "explain", "read", "write", "delete", "activate", "generate", "*"];

const LIFETIME_PRESETS = [
  { label: "1 Hour", minutes: 60 },
  { label: "24 Hours", minutes: 1440 },
  { label: "7 Days", minutes: 10080 },
  { label: "30 Days", minutes: 43200 },
  { label: "90 Days", minutes: 129600 },
  { label: "365 Days", minutes: 525600 }
];

const POLICY_PRESETS: Record<string, AppKeyPolicyStatementDto[]> = {
  AuthorizeOnly: [
    { effect: "Allow", resources: ["authorize"], actions: ["check", "explain"] }
  ],
  ReadOnly: [
    { effect: "Allow", resources: ["authorize"], actions: ["check", "explain"] },
    { effect: "Allow", resources: ["policies", "tenants", "entities", "roles", "audit"], actions: ["read"] }
  ],
  PolicyPublisher: [
    { effect: "Allow", resources: ["policies", "entities"], actions: ["read", "write", "generate"] }
  ],
  FullAppAccess: [
    { effect: "Allow", resources: ["*"], actions: ["*"] }
  ]
};

export const AppApiKeysTab: React.FC<Props> = ({ appId, apiFetch }) => {
  const queryClient = useQueryClient();

  const [keyMode, setKeyMode] = useState<"generate" | "external">("generate");
  const [name, setName] = useState("");
  const [externalKeyOrHash, setExternalKeyOrHash] = useState("");
  const [isPreHashed, setIsPreHashed] = useState(false);
  const [externalKeyId, setExternalKeyId] = useState("");
  const [lifetimeMinutes, setLifetimeMinutes] = useState(43200);
  const [preset, setPreset] = useState<string>("AuthorizeOnly");
  const [statements, setStatements] = useState<AppKeyPolicyStatementDto[]>(POLICY_PRESETS.AuthorizeOnly);
  const [customResourceDraft, setCustomResourceDraft] = useState<Record<number, string>>({});

  // One-time secret reveal state (cleared on dismiss)
  const [createdKey, setCreatedKey] = useState<CreateAppKeyResponse | null>(null);
  const [copied, setCopied] = useState(false);

  // Edit policy modal state
  const [editingKey, setEditingKey] = useState<AppKeyMetadataDto | null>(null);
  const [editStatements, setEditStatements] = useState<AppKeyPolicyStatementDto[]>([]);

  const { data: keys = [], isLoading } = useQuery<AppKeyMetadataDto[]>({
    queryKey: ["app-api-keys", appId],
    queryFn: () => apiFetch(`/api/v1/apps/${appId}/api-keys`)
  });

  const createKeyMutation = useMutation({
    mutationFn: () =>
      apiFetch<CreateAppKeyResponse>(`/api/v1/apps/${appId}/api-keys`, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          lifetimeMinutes,
          scope: preset === "Custom" ? "Custom" : preset,
          policy: { statements }
        })
      }),
    onSuccess: (res) => {
      setCreatedKey(res);
      setCopied(false);
      setName("");
      queryClient.invalidateQueries({ queryKey: ["app-api-keys", appId] });
    }
  });

  const registerExternalKeyMutation = useMutation({
    mutationFn: () =>
      apiFetch<AppKeyMetadataDto>(`/api/v1/apps/${appId}/api-keys/external`, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          externalKeyOrHash: externalKeyOrHash.trim(),
          isPreHashed,
          externalKeyId: externalKeyId.trim() || null,
          lifetimeMinutes,
          scope: preset === "Custom" ? "Custom" : preset,
          policy: { statements }
        })
      }),
    onSuccess: () => {
      setName("");
      setExternalKeyOrHash("");
      setExternalKeyId("");
      queryClient.invalidateQueries({ queryKey: ["app-api-keys", appId] });
    }
  });

  const updatePolicyMutation = useMutation({
    mutationFn: ({ keyId, policy }: { keyId: string; policy: AppKeyPolicyDto }) =>
      apiFetch<AppKeyMetadataDto>(`/api/v1/apps/${appId}/api-keys/${keyId}/policy`, {
        method: "PUT",
        body: JSON.stringify({ policy })
      }),
    onSuccess: () => {
      setEditingKey(null);
      queryClient.invalidateQueries({ queryKey: ["app-api-keys", appId] });
    }
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (keyId: string) =>
      apiFetch<void>(`/api/v1/apps/${appId}/api-keys/${keyId}`, { method: "DELETE" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["app-api-keys", appId] });
    }
  });

  const handlePresetChange = (nextPreset: string) => {
    setPreset(nextPreset);
    if (POLICY_PRESETS[nextPreset]) {
      setStatements(POLICY_PRESETS[nextPreset].map((s) => ({ ...s, resources: [...s.resources], actions: [...s.actions] })));
    }
  };

  const toggleItem = (
    list: AppKeyPolicyStatementDto[],
    setter: React.Dispatch<React.SetStateAction<AppKeyPolicyStatementDto[]>>,
    idx: number,
    field: "resources" | "actions",
    value: string
  ) => {
    setPreset("Custom");
    setter(
      list.map((s, i) => {
        if (i !== idx) return s;
        const exists = s[field].includes(value);
        const next = exists ? s[field].filter((v) => v !== value) : [...s[field], value];
        return { ...s, [field]: next };
      })
    );
  };

  const addCustomResource = (idx: number) => {
    const raw = (customResourceDraft[idx] || "").trim();
    if (!raw) return;
    setPreset("Custom");
    setStatements((prev) =>
      prev.map((s, i) =>
        i === idx && !s.resources.includes(raw)
          ? { ...s, resources: [...s.resources, raw] }
          : s
      )
    );
    setCustomResourceDraft((prev) => ({ ...prev, [idx]: "" }));
  };

  const copyPlainText = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  const renderPolicyEditor = (
    list: AppKeyPolicyStatementDto[],
    setter: React.Dispatch<React.SetStateAction<AppKeyPolicyStatementDto[]>>,
    allowCustomResourceInput: boolean
  ) => (
    <div className="space-y-3">
      {list.map((stmt, idx) => (
        <div key={idx} className="p-3 rounded-lg border border-slate-200 bg-slate-50 space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                Statement #{idx + 1}
              </span>
              <div className="inline-flex rounded-md border border-slate-200 overflow-hidden">
                {(["Allow", "Deny"] as const).map((eff) => (
                  <button
                    key={eff}
                    type="button"
                    onClick={() => {
                      setPreset("Custom");
                      setter(list.map((s, i) => (i === idx ? { ...s, effect: eff } : s)));
                    }}
                    className={`px-2.5 py-0.5 text-[11px] font-bold transition ${
                      stmt.effect === eff
                        ? eff === "Allow"
                          ? "bg-emerald-600 text-white"
                          : "bg-rose-600 text-white"
                        : "bg-white text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    {eff}
                  </button>
                ))}
              </div>
            </div>
            {list.length > 1 && (
              <button
                type="button"
                onClick={() => {
                  setPreset("Custom");
                  setter(list.filter((_, i) => i !== idx));
                }}
                className="text-xs text-slate-400 hover:text-rose-600"
                title="Remove statement"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div>
            <div className="text-[11px] font-semibold text-slate-600 mb-1">Sentinel Resources</div>
            <div className="flex flex-wrap gap-1.5">
              {ALL_RESOURCES.map((res) => {
                const active = stmt.resources.includes(res);
                return (
                  <button
                    key={res}
                    type="button"
                    onClick={() => toggleItem(list, setter, idx, "resources", res)}
                    className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                      active
                        ? "bg-indigo-600 text-white border-indigo-600"
                        : "bg-white text-slate-600 border-slate-300 hover:bg-slate-100"
                    }`}
                  >
                    {res}
                  </button>
                );
              })}
              {stmt.resources
                .filter((r) => !ALL_RESOURCES.includes(r))
                .map((customRes) => (
                  <button
                    key={customRes}
                    type="button"
                    onClick={() => toggleItem(list, setter, idx, "resources", customRes)}
                    className="px-2 py-0.5 rounded text-[11px] font-mono bg-purple-600 text-white border border-purple-600"
                    title="Click to remove scoped resource"
                  >
                    {customRes} ×
                  </button>
                ))}
            </div>
            {allowCustomResourceInput && (
              <div className="mt-1.5 flex items-center gap-1.5">
                <input
                  value={customResourceDraft[idx] || ""}
                  onChange={(e) => setCustomResourceDraft((prev) => ({ ...prev, [idx]: e.target.value }))}
                  placeholder="Optional scoped resource e.g. policies/billing or tenants/acme"
                  className="flex-1 px-2 py-1 text-[11px] font-mono border border-slate-300 rounded bg-white"
                />
                <button
                  type="button"
                  onClick={() => addCustomResource(idx)}
                  className="px-2 py-1 text-[11px] font-semibold bg-white border border-slate-300 rounded hover:bg-slate-100"
                >
                  + Scope
                </button>
              </div>
            )}
          </div>

          <div>
            <div className="text-[11px] font-semibold text-slate-600 mb-1">Allowed / Denied Actions</div>
            <div className="flex flex-wrap gap-1.5">
              {ALL_ACTIONS.map((act) => {
                const active = stmt.actions.includes(act);
                return (
                  <button
                    key={act}
                    type="button"
                    onClick={() => toggleItem(list, setter, idx, "actions", act)}
                    className={`px-2 py-0.5 rounded text-[11px] font-mono border transition ${
                      active
                        ? "bg-slate-900 text-white border-slate-900"
                        : "bg-white text-slate-600 border-slate-300 hover:bg-slate-100"
                    }`}
                  >
                    {act}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      ))}

      <button
        type="button"
        onClick={() => {
          setPreset("Custom");
          setter([...list, { effect: "Allow", resources: ["policies"], actions: ["read"] }]);
        }}
        className="text-xs font-semibold text-indigo-600 hover:text-indigo-800 inline-flex items-center gap-1"
      >
        <Plus className="w-3.5 h-3.5" /> Add Policy Statement (Allow / Deny)
      </button>
    </div>
  );

  return (
    <div className="flex-1 p-6 space-y-6 overflow-y-auto bg-slate-50">
      {/* One-Time Secret Reveal Banner */}
      {createdKey && (
        <div className="p-4 rounded-xl border-2 border-amber-400 bg-amber-50 shadow-sm space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2 text-amber-900">
              <ShieldAlert className="w-5 h-5 shrink-0 text-amber-600" />
              <div>
                <h4 className="text-sm font-bold">
                  API Key Created: {createdKey.metadata.name} ({createdKey.metadata.keyId})
                </h4>
                <p className="text-xs text-amber-800 mt-0.5">{createdKey.oneTimeNotice}</p>
              </div>
            </div>
            <button
              onClick={() => setCreatedKey(null)}
              className="px-2.5 py-1 text-xs font-semibold rounded-md bg-amber-200/80 text-amber-900 hover:bg-amber-300"
            >
              I have saved this key — Dismiss
            </button>
          </div>

          <div className="flex items-center gap-2 bg-slate-900 text-emerald-300 px-3 py-2.5 rounded-lg font-mono text-xs break-all">
            <span className="flex-1 select-all">{createdKey.plainTextKey}</span>
            <button
              onClick={() => copyPlainText(createdKey.plainTextKey)}
              className="px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-sans font-semibold text-xs inline-flex items-center gap-1 shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? "Copied!" : "Copy Key"}
            </button>
          </div>
          <div className="text-[11px] text-amber-900 font-mono">
            SDK Header: <code>X-Api-Key: {createdKey.plainTextKey.slice(0, 28)}...</code>
          </div>
        </div>
      )}

      <div className="grid grid-cols-12 gap-6">
        {/* Left: Create Key + Fine-Grained Policy Builder */}
        <div className="col-span-5 bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Key className="w-4 h-4 text-indigo-600" />
              <h3 className="text-sm font-bold text-slate-900">
                {keyMode === "generate" ? "Generate Scoped App API Key" : "Import External API Key (BYOK)"}
              </h3>
            </div>
            <div className="inline-flex rounded-lg border border-slate-200 overflow-hidden text-[11px] font-semibold">
              <button
                type="button"
                onClick={() => setKeyMode("generate")}
                className={`px-2.5 py-1 transition ${keyMode === "generate" ? "bg-slate-900 text-white" : "bg-white text-slate-600"}`}
              >
                Generate
              </button>
              <button
                type="button"
                onClick={() => setKeyMode("external")}
                className={`px-2.5 py-1 transition ${keyMode === "external" ? "bg-slate-900 text-white" : "bg-white text-slate-600"}`}
              >
                Import (BYOK)
              </button>
            </div>
          </div>
          <p className="text-xs text-slate-500">
            {keyMode === "generate"
              ? <>SDK calls authenticate with <code className="font-mono">X-Api-Key</code> and are authorized fail-closed against the key's fine-grained Sentinel resource &amp; action policy.</>
              : <>Register an externally generated key (Apigee, Kong, AWS, Vault) or its pre-computed SHA-256 hash. Sentinel hashes raw keys immediately and never stores plaintext.</>}
          </p>

          <div className="space-y-3">
            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">Key Name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={keyMode === "generate" ? "e.g. prod-orders-sdk or ci-policy-deployer" : "e.g. apigee-gateway-prod-key"}
                className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>

            {keyMode === "external" && (
              <div className="p-3 rounded-lg bg-indigo-50/60 border border-indigo-200 space-y-2.5">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    {isPreHashed ? "SHA-256 Hex Digest (64 hex chars)" : "External API Key (min 16 chars)"}
                  </label>
                  <input
                    type="password"
                    value={externalKeyOrHash}
                    onChange={(e) => setExternalKeyOrHash(e.target.value)}
                    placeholder={isPreHashed ? "e.g. 9f86d081884c7d659a2feaa0c55ad015..." : "Paste externally issued API key"}
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg bg-white"
                  />
                </div>
                <div className="flex items-center justify-between gap-3">
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={isPreHashed}
                      onChange={(e) => setIsPreHashed(e.target.checked)}
                    />
                    Value is already a SHA-256 hex hash
                  </label>
                  <input
                    value={externalKeyId}
                    onChange={(e) => setExternalKeyId(e.target.value)}
                    placeholder="Optional Key ID (e.g. ext_gw_01)"
                    className="w-48 px-2 py-1 text-[11px] font-mono border border-slate-300 rounded bg-white"
                  />
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Key Lifetime</label>
                <select
                  value={LIFETIME_PRESETS.some((p) => p.minutes === lifetimeMinutes) ? lifetimeMinutes : "custom"}
                  onChange={(e) => {
                    if (e.target.value !== "custom") setLifetimeMinutes(Number(e.target.value));
                  }}
                  className="w-full px-2.5 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                >
                  {LIFETIME_PRESETS.map((p) => (
                    <option key={p.minutes} value={p.minutes}>
                      {p.label}
                    </option>
                  ))}
                  <option value="custom">Custom (minutes)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Minutes (5 – 525,600)</label>
                <input
                  type="number"
                  min={5}
                  max={525600}
                  value={lifetimeMinutes}
                  onChange={(e) => setLifetimeMinutes(Number(e.target.value))}
                  className="w-full px-2.5 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1">Policy Preset</label>
              <div className="grid grid-cols-2 gap-1.5">
                {["AuthorizeOnly", "ReadOnly", "PolicyPublisher", "FullAppAccess"].map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => handlePresetChange(p)}
                    className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold border transition text-left ${
                      preset === p
                        ? "bg-indigo-50 border-indigo-600 text-indigo-800"
                        : "bg-white border-slate-200 text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-semibold text-slate-700">
                  Fine-Grained Key Policy (Explicit Deny Overrides Allow)
                </label>
              </div>
              {renderPolicyEditor(statements, setStatements, true)}
            </div>

            {(createKeyMutation.isError || registerExternalKeyMutation.isError) && (
              <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">
                {((createKeyMutation.error || registerExternalKeyMutation.error) as Error).message}
              </div>
            )}

            {keyMode === "generate" ? (
              <button
                type="button"
                disabled={!name.trim() || createKeyMutation.isPending}
                onClick={() => createKeyMutation.mutate()}
                className="w-full py-2 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
              >
                <Plus className="w-4 h-4" />
                {createKeyMutation.isPending ? "Generating Key..." : "Generate One-Time API Key"}
              </button>
            ) : (
              <button
                type="button"
                disabled={!name.trim() || !externalKeyOrHash.trim() || registerExternalKeyMutation.isPending}
                onClick={() => registerExternalKeyMutation.mutate()}
                className="w-full py-2 px-4 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-50 text-white text-xs font-bold inline-flex items-center justify-center gap-1.5"
              >
                <Plus className="w-4 h-4" />
                {registerExternalKeyMutation.isPending ? "Registering External Key..." : "Register External API Key (BYOK)"}
              </button>
            )}
          </div>
        </div>

        {/* Right: Existing Keys Ledger */}
        <div className="col-span-7 bg-white rounded-xl border border-slate-200 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Registered App API Keys ({keys.length})</h3>
              <p className="text-xs text-slate-500">
                Only SHA-256 hashes &amp; policies are stored via the configured <code className="font-mono">ISecretStorageProvider</code>.
              </p>
            </div>
          </div>

          {isLoading ? (
            <div className="p-6 text-center text-xs text-slate-500">Loading API keys...</div>
          ) : keys.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-slate-300 rounded-xl text-xs text-slate-500 space-y-1">
              <Key className="w-6 h-6 mx-auto text-slate-400" />
              <div className="font-semibold text-slate-700">No API keys created for {appId} yet</div>
              <div>Generate a scoped key on the left to authenticate SDK-to-Sentinel calls.</div>
            </div>
          ) : (
            <div className="space-y-3">
              {keys.map((k) => (
                <div key={k.keyId} className="p-4 rounded-xl border border-slate-200 hover:border-slate-300 space-y-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-sm text-slate-900">{k.name}</span>
                        <span
                          className={`px-2 py-0.5 text-[10px] font-bold rounded-full ${
                            k.status === "Active"
                              ? "bg-emerald-100 text-emerald-800"
                              : k.status === "Expired"
                              ? "bg-amber-100 text-amber-800"
                              : "bg-rose-100 text-rose-800"
                          }`}
                        >
                          {k.status.toUpperCase()}
                        </span>
                        <span className="px-2 py-0.5 text-[10px] font-semibold rounded bg-indigo-50 text-indigo-700">
                          {k.scope}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-3 mt-1 text-[11px] text-slate-500">
                        <span className="font-mono text-slate-700">{k.keyPrefix}</span>
                        <span className="inline-flex items-center gap-1">
                          <Database className="w-3 h-3" /> {k.storageProvider}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="w-3 h-3" /> Expires {new Date(k.expiresAtUtc).toLocaleString()}
                        </span>
                      </div>
                    </div>

                    {k.status === "Active" && (
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingKey(k);
                            setEditStatements(
                              k.policy.statements.map((s) => ({
                                ...s,
                                resources: [...s.resources],
                                actions: [...s.actions]
                              }))
                            );
                          }}
                          className="px-2.5 py-1 text-xs font-semibold rounded-md border border-slate-300 text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                        >
                          <SlidersHorizontal className="w-3 h-3" /> Edit Policy
                        </button>
                        <button
                          type="button"
                          onClick={() => revokeKeyMutation.mutate(k.keyId)}
                          className="px-2.5 py-1 text-xs font-semibold rounded-md border border-rose-200 text-rose-700 hover:bg-rose-50 inline-flex items-center gap-1"
                        >
                          <Trash2 className="w-3 h-3" /> Revoke
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Policy Statements Summary */}
                  <div className="flex flex-wrap gap-1.5 pt-1 border-t border-slate-100">
                    {k.policy.statements.map((s, idx) => (
                      <span
                        key={idx}
                        className={`px-2 py-0.5 rounded text-[11px] font-mono inline-flex items-center gap-1 ${
                          s.effect === "Deny"
                            ? "bg-rose-50 text-rose-800 border border-rose-200"
                            : "bg-slate-100 text-slate-700 border border-slate-200"
                        }`}
                      >
                        <ShieldCheck className="w-3 h-3 shrink-0" />
                        <strong>{s.effect.toUpperCase()}</strong> [{s.resources.join(", ")}] → [{s.actions.join(", ")}]
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Edit Policy Modal */}
      {editingKey && (
        <div className="fixed inset-0 bg-slate-900/50 flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-xl max-w-xl w-full p-5 space-y-4 shadow-xl max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-slate-900">
                  Update Fine-Grained Policy — {editingKey.name}
                </h4>
                <p className="text-xs text-slate-500">
                  Takes effect immediately without rotating the API key secret.
                </p>
              </div>
              <button onClick={() => setEditingKey(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>

            {renderPolicyEditor(editStatements, setEditStatements, false)}

            {updatePolicyMutation.isError && (
              <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">
                {(updatePolicyMutation.error as Error).message}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => setEditingKey(null)}
                className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={updatePolicyMutation.isPending}
                onClick={() =>
                  updatePolicyMutation.mutate({
                    keyId: editingKey.keyId,
                    policy: { statements: editStatements }
                  })
                }
                className="px-4 py-1.5 text-xs font-bold rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white"
              >
                {updatePolicyMutation.isPending ? "Saving..." : "Save Policy"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
