import {
  AppKeyMetadata,
  AppKeyPolicy,
  CanBatchRequest,
  CanBatchResponse,
  CanRequest,
  CanResponse,
  CreateAppKeyRequest,
  CreateAppKeyResponse,
  ExplainRequest,
  ISentinelTransport,
  PermissionsRequest,
  PermissionsResponse,
  RegisterExternalAppKeyRequest,
  SentinelClientOptions,
  SentinelError,
  SentinelForbiddenError,
  SentinelNotFoundError,
  SentinelUnauthorizedError,
  SentinelValidationError
} from "./types.js";
import { SentinelTelemetryHelper } from "./telemetry.js";

export class HttpSentinelTransport implements ISentinelTransport {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly telemetry: SentinelTelemetryHelper;

  constructor(private readonly options: SentinelClientOptions, telemetry?: SentinelTelemetryHelper) {
    this.baseUrl = options.endpoint.replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.telemetry = telemetry ?? new SentinelTelemetryHelper(options);
  }

  private async buildHeaders(method: string, path: string, body?: string): Promise<Record<string, string>> {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.options.apiKey) headers["X-Api-Key"] = this.options.apiKey;
    if (this.options.bearerTokenProvider) {
      const token = await this.options.bearerTokenProvider();
      if (token) headers["Authorization"] = `Bearer ${token}`;
    }
    if (this.options.platformAdminKey) headers["X-Platform-Admin-Key"] = this.options.platformAdminKey;
    if (this.options.oauthClientId) headers["X-OAuth-Client-Id"] = this.options.oauthClientId;
    if (this.options.authHeadersProvider) {
      const custom = await this.options.authHeadersProvider({ method, path, body, transport: "http" });
      Object.assign(headers, custom);
    }
    return headers;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const op = `${method} ${path}`;
    const { span, traceparent } = await this.telemetry.startSpan(method.toLowerCase(), path);
    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const jsonBody = body !== undefined ? JSON.stringify(body) : undefined;
    try {
      const headers = await this.buildHeaders(method, path, jsonBody);
      if (traceparent && !headers["traceparent"]) headers["traceparent"] = traceparent;
      this.telemetry.logTraceStart(op, path, traceparent);

      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: jsonBody,
        signal: controller.signal
      });
      if (!res.ok) {
        const text = await res.text().catch(() => res.statusText);
        let mapped: SentinelError;
        if (res.status === 401) mapped = new SentinelUnauthorizedError(text);
        else if (res.status === 403) mapped = new SentinelForbiddenError(text);
        else if (res.status === 404) mapped = new SentinelNotFoundError(text);
        else if (res.status === 400 || res.status === 422) mapped = new SentinelValidationError(text);
        else mapped = new SentinelError(`Sentinel HTTP ${res.status}: ${text}`, res.status);
        this.telemetry.logFailure(op, path, performance.now() - start, mapped, res.status, span);
        throw mapped;
      }
      const result = res.status === 204 ? (undefined as T) : ((await res.json()) as T);
      this.telemetry.logSuccess(op, path, performance.now() - start, span);
      return result;
    } catch (err) {
      if (!(err instanceof SentinelError)) {
        this.telemetry.logFailure(op, path, performance.now() - start, err, undefined, span);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  private async requestDelete(path: string): Promise<boolean> {
    try {
      await this.request<void>("DELETE", path);
      return true;
    } catch (e) {
      if (e instanceof SentinelNotFoundError) return false;
      throw e;
    }
  }

  private qs(params: Record<string, string | number | undefined>): string {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") sp.set(k, String(v));
    }
    const s = sp.toString();
    return s ? `?${s}` : "";
  }

  can(appId: string, req: CanRequest) { return this.request<CanResponse>("POST", `/api/v1/apps/${appId}/authorize/can`, req); }
  canBatch(appId: string, req: CanBatchRequest) { return this.request<CanBatchResponse>("POST", `/api/v1/apps/${appId}/authorize/can-batch`, req); }
  permissions(appId: string, req: PermissionsRequest) { return this.request<PermissionsResponse>("POST", `/api/v1/apps/${appId}/authorize/permissions`, req); }
  explain(appId: string, req: ExplainRequest) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/authorize/explain`, req); }

  playgroundEvaluate(req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", "/api/v1/playground/evaluate", req); }
  playgroundGenerate(req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", "/api/v1/playground/generate", req); }

  listPolicies(appId: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/policies`); }
  createPolicy(appId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/policies`, req); }
  publishPolicyBundle(appId: string, policyId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/policies/${policyId}/bundles`, req); }
  listPolicyVersions(appId: string, policyId: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/policies/${policyId}/versions`); }
  getPolicyVersion(appId: string, policyId: string, version: number) { return this.request<Record<string, unknown>>("GET", `/api/v1/apps/${appId}/policies/${policyId}/versions/${version}`); }
  activatePolicyVersion(appId: string, policyId: string, version: number, req: { reason: string }) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/policies/${policyId}/versions/${version}/activate`, req); }
  listPolicyActivations(appId: string, policyId?: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/policy-bundles/activations${this.qs({ policyId })}`); }
  generatePolicy(appId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/policies/generate`, req); }

  listTenants(appId: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/tenants`); }
  registerTenant(appId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/tenants`, req); }
  assignTenantPolicy(appId: string, tenantId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("PUT", `/api/v1/apps/${appId}/tenants/${tenantId}/policy`, req); }

  syncEntities(appId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("PUT", `/api/v1/apps/${appId}/entities`, req); }
  listEntities(appId: string, entityType?: string, tenantId?: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/entities${this.qs({ entityType, tenantId })}`); }
  registerServicePrincipal(appId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/service-principals`, req); }
  listM2mClients(appId: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/m2m-clients`); }

  listRoleGrants(appId: string, tenantId?: string) { return this.request<unknown[]>("GET", `/api/v1/apps/${appId}/role-grants${this.qs({ tenantId })}`); }
  grantPermanentRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/principals/${principalType}/${principalId}/roles`, req); }
  grantTemporaryRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", `/api/v1/apps/${appId}/principals/${principalType}/${principalId}/temporary-roles`, req); }
  revokeRoleGrant(appId: string, principalType: string, principalId: string, grantId: string) { return this.requestDelete(`/api/v1/apps/${appId}/principals/${principalType}/${principalId}/role-grants/${grantId}`); }

  queryAppAudit(appId: string, filter?: { tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }) {
    return this.request<Record<string, unknown>>("GET", `/api/v1/apps/${appId}/audit-trail${this.qs(filter ?? {})}`);
  }

  listApiKeys(appId: string) { return this.request<AppKeyMetadata[]>("GET", `/api/v1/apps/${appId}/api-keys`); }
  createApiKey(appId: string, req: CreateAppKeyRequest) { return this.request<CreateAppKeyResponse>("POST", `/api/v1/apps/${appId}/api-keys`, req); }
  registerExternalApiKey(appId: string, req: RegisterExternalAppKeyRequest) { return this.request<AppKeyMetadata>("POST", `/api/v1/apps/${appId}/api-keys/external`, req); }
  updateApiKeyPolicy(appId: string, keyId: string, policy: AppKeyPolicy) { return this.request<AppKeyMetadata>("PUT", `/api/v1/apps/${appId}/api-keys/${keyId}/policy`, { policy }); }
  revokeApiKey(appId: string, keyId: string) { return this.requestDelete(`/api/v1/apps/${appId}/api-keys/${keyId}`); }

  listApps() { return this.request<unknown[]>("GET", "/api/v1/admin/apps"); }
  registerApp(req: Record<string, unknown>) { return this.request<Record<string, unknown>>("POST", "/api/v1/admin/apps", req); }
  queryGlobalAudit(filter?: { appId?: string; tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }) {
    return this.request<Record<string, unknown>>("GET", `/api/v1/admin/audit-trail${this.qs(filter ?? {})}`);
  }
  getSystemHealth() { return this.request<Record<string, unknown>>("GET", "/api/v1/admin/health/components"); }

  close(): void { /* fetch requires no cleanup */ }
}
