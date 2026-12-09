export type SentinelTransportMode = "http" | "grpc";
export type SentinelLogLevel = "silent" | "error" | "warn" | "info" | "trace";

export interface SentinelLogger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
  trace(message: string, meta?: Record<string, unknown>): void;
}

export interface SentinelOtelSpan {
  setAttribute?(key: string, value: string | number | boolean): void;
  setStatus?(status: { code: number; message?: string }): void;
  end?(): void;
}

export interface SentinelOtelTracer {
  startSpan(name: string, options?: { attributes?: Record<string, string | number | boolean> }): SentinelOtelSpan;
}

export interface SentinelRequestContext {
  method: string;
  path: string;
  body?: string;
  transport: SentinelTransportMode;
}

export interface SentinelClientOptions {
  /** Base HTTP endpoint (e.g. "http://localhost:8080") */
  endpoint: string;
  /** Dedicated gRPC host:port (e.g. "localhost:8081"); derived from endpoint if omitted */
  grpcEndpoint?: string;
  /** Transport protocol: "http" (default) or "grpc" */
  transport?: SentinelTransportMode;
  /** Default application ID used when calls omit an explicit appId */
  defaultAppId?: string;
  /** Scoped App API Key (snt_live_... or BYOK external key) sent via X-Api-Key / x-api-key */
  apiKey?: string;
  /** Optional request-aware custom authentication headers provider (HMAC signatures, custom gateway headers, etc.) */
  authHeadersProvider?: (req: SentinelRequestContext) => Promise<Record<string, string>> | Record<string, string>;
  /** Optional dynamic OIDC/JWT bearer token provider */
  bearerTokenProvider?: () => Promise<string> | string;
  /** Optional Platform Admin key for admin endpoints */
  platformAdminKey?: string;
  /** Optional OAuth M2M Client ID header */
  oauthClientId?: string;
  /** Request timeout in milliseconds (default: 5000) */
  timeoutMs?: number;
  /** Use TLS for gRPC channel (default: true if endpoint starts with https://) */
  grpcUseTls?: boolean;
  /** Optional path to authz.proto (defaults to bundled sdks/proto/authz.proto) */
  protoPath?: string;
  /** Optional custom structured logger (info, warn, error, trace). Defaults to console logger at `logLevel`. */
  logger?: SentinelLogger;
  /** Minimum log level when using the built-in console logger (default: "warn"). */
  logLevel?: SentinelLogLevel;
  /** Opt-in OpenTelemetry tracing (auto-discovers `@opentelemetry/api` if installed, or uses `otelTracer`). Default: false. */
  enableOpenTelemetry?: boolean;
  /** Optional explicit OpenTelemetry Tracer instance when `enableOpenTelemetry` is true. */
  otelTracer?: SentinelOtelTracer;
  /** Latency threshold in ms above which a WARN log is emitted (default: 250). */
  slowRequestThresholdMs?: number;
}

export class SentinelError extends Error {
  constructor(message: string, public readonly statusCode?: number) {
    super(message);
    this.name = new.target.name;
  }
}
export class SentinelValidationError extends SentinelError {
  constructor(message: string) { super(message, 422); }
}
export class SentinelUnauthorizedError extends SentinelError {
  constructor(message: string) { super(message, 401); }
}
export class SentinelForbiddenError extends SentinelError {
  constructor(message: string) { super(message, 403); }
}
export class SentinelNotFoundError extends SentinelError {
  constructor(message: string) { super(message, 404); }
}

export interface EntityRef { type: string; id: string; }
export interface PrincipalInput { type: string; id: string; roles?: string[]; attributes?: Record<string, unknown>; }
export interface ResourceInput { type: string; id: string; parents?: EntityRef[]; attributes?: Record<string, unknown>; }
export interface EntityInput { type: string; id: string; parents?: EntityRef[]; attributes?: Record<string, unknown>; }

export interface CanRequest {
  principal: PrincipalInput;
  action: string;
  resource: ResourceInput;
  context?: Record<string, unknown>;
  additionalEntities?: EntityInput[];
  tenantId?: string;
}

export interface CanResponse {
  allowed: boolean;
  decision: string;
  policyVersion: number;
  determiningPolicies: string[];
  errors: string[];
  evaluationDurationMs: number;
  policyId?: string;
  tenantId?: string;
}

export interface CanBatchItem { correlationId: string; action: string; resource: ResourceInput; }
export interface CanBatchRequest { principal: PrincipalInput; items: CanBatchItem[]; context?: Record<string, unknown>; tenantId?: string; }
export interface CanBatchItemResult { correlationId: string; allowed: boolean; determiningPolicies: string[]; }
export interface CanBatchResponse { policyVersion: number; results: CanBatchItemResult[]; evaluationDurationMs: number; policyId?: string; tenantId?: string; }

export interface PermissionsRequest {
  principal: PrincipalInput;
  resource: ResourceInput;
  context?: Record<string, unknown>;
  filterActions?: string[];
  includeDeniedDiagnostics?: boolean;
  tenantId?: string;
}
export interface PermissionsResponse {
  principal: string;
  resource: string;
  policyVersion: number;
  permissions: string[];
  denied?: Record<string, { reason: string; determiningPolicies: string[] }>;
  evaluationDurationMs: number;
  policyId?: string;
}

export interface ExplainRequest {
  principal: PrincipalInput;
  action: string;
  resource: ResourceInput;
  context?: Record<string, unknown>;
  additionalEntities?: EntityInput[];
  includeUnmatchedPolicies?: boolean;
  tenantId?: string;
  policyId?: string;
}

export interface AppKeyPolicyStatement {
  effect: "Allow" | "Deny";
  resources: string[];
  actions: string[];
}
export interface AppKeyPolicy { statements: AppKeyPolicyStatement[]; }
export interface CreateAppKeyRequest {
  name: string;
  lifetimeMinutes?: number;
  scope?: string;
  policy?: AppKeyPolicy;
}
export interface RegisterExternalAppKeyRequest {
  name: string;
  externalKeyOrHash: string;
  isPreHashed?: boolean;
  externalKeyId?: string;
  lifetimeMinutes?: number;
  scope?: string;
  policy?: AppKeyPolicy;
}
export interface AppKeyMetadata {
  keyId: string;
  appId: string;
  name: string;
  keyPrefix: string;
  scope: string;
  policy: AppKeyPolicy;
  status: "Active" | "Expired" | "Revoked";
  storageProvider: string;
  createdBy: string;
  createdAtUtc: string;
  expiresAtUtc: string;
  revokedAtUtc?: string;
  lastUsedAtUtc?: string;
}
export interface CreateAppKeyResponse {
  metadata: AppKeyMetadata;
  plainTextKey: string;
  oneTimeNotice: string;
}

export interface ISentinelTransport {
  can(appId: string, req: CanRequest): Promise<CanResponse>;
  canBatch(appId: string, req: CanBatchRequest): Promise<CanBatchResponse>;
  permissions(appId: string, req: PermissionsRequest): Promise<PermissionsResponse>;
  explain(appId: string, req: ExplainRequest): Promise<Record<string, unknown>>;

  playgroundEvaluate(req: Record<string, unknown>): Promise<Record<string, unknown>>;
  playgroundGenerate(req: Record<string, unknown>): Promise<Record<string, unknown>>;

  listPolicies(appId: string): Promise<unknown[]>;
  createPolicy(appId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  publishPolicyBundle(appId: string, policyId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  listPolicyVersions(appId: string, policyId: string): Promise<unknown[]>;
  getPolicyVersion(appId: string, policyId: string, version: number): Promise<Record<string, unknown>>;
  activatePolicyVersion(appId: string, policyId: string, version: number, req: { reason: string }): Promise<Record<string, unknown>>;
  listPolicyActivations(appId: string, policyId?: string): Promise<unknown[]>;
  generatePolicy(appId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;

  listTenants(appId: string): Promise<unknown[]>;
  registerTenant(appId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  assignTenantPolicy(appId: string, tenantId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;

  syncEntities(appId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  listEntities(appId: string, entityType?: string, tenantId?: string): Promise<unknown[]>;
  registerServicePrincipal(appId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  listM2mClients(appId: string): Promise<unknown[]>;

  listRoleGrants(appId: string, tenantId?: string): Promise<unknown[]>;
  grantPermanentRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  grantTemporaryRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>): Promise<Record<string, unknown>>;
  revokeRoleGrant(appId: string, principalType: string, principalId: string, grantId: string): Promise<boolean>;

  queryAppAudit(appId: string, filter?: { tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }): Promise<Record<string, unknown>>;

  listApiKeys(appId: string): Promise<AppKeyMetadata[]>;
  createApiKey(appId: string, req: CreateAppKeyRequest): Promise<CreateAppKeyResponse>;
  registerExternalApiKey(appId: string, req: RegisterExternalAppKeyRequest): Promise<AppKeyMetadata>;
  updateApiKeyPolicy(appId: string, keyId: string, policy: AppKeyPolicy): Promise<AppKeyMetadata>;
  revokeApiKey(appId: string, keyId: string): Promise<boolean>;

  listApps(): Promise<unknown[]>;
  registerApp(req: Record<string, unknown>): Promise<Record<string, unknown>>;
  queryGlobalAudit(filter?: { appId?: string; tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }): Promise<Record<string, unknown>>;
  getSystemHealth(): Promise<Record<string, unknown>>;

  close(): void;
}
