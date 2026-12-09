import path from "node:path";
import { fileURLToPath } from "node:url";
import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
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
  PrincipalInput,
  RegisterExternalAppKeyRequest,
  ResourceInput,
  SentinelClientOptions,
  SentinelError,
  SentinelForbiddenError,
  SentinelNotFoundError,
  SentinelUnauthorizedError,
  SentinelValidationError
} from "./types.js";
import { SentinelTelemetryHelper } from "./telemetry.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export class GrpcSentinelTransport implements ISentinelTransport {
  private readonly dataPlane: any;
  private readonly controlPlane: any;
  private readonly admin: any;
  private readonly playground: any;
  private readonly timeoutMs: number;
  private readonly telemetry: SentinelTelemetryHelper;

  constructor(private readonly options: SentinelClientOptions, telemetry?: SentinelTelemetryHelper) {
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.telemetry = telemetry ?? new SentinelTelemetryHelper(options);
    const protoPath = options.protoPath ?? path.resolve(__dirname, "../../proto/authz.proto");
    const pkgDef = protoLoader.loadSync(protoPath, {
      keepCase: true,
      longs: Number,
      enums: String,
      defaults: true,
      oneofs: true
    });
    const proto: any = grpc.loadPackageDefinition(pkgDef).platform;
    const v1 = proto.authz.v1;

    const rawTarget = options.grpcEndpoint ?? options.endpoint.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    const useTls = options.grpcUseTls ?? options.endpoint.startsWith("https://");
    const creds = useTls ? grpc.credentials.createSsl() : grpc.credentials.createInsecure();

    this.dataPlane = new v1.AuthzDataPlane(rawTarget, creds);
    this.controlPlane = new v1.AuthzControlPlane(rawTarget, creds);
    this.admin = new v1.AuthzAdmin(rawTarget, creds);
    this.playground = new v1.AuthzPlayground(rawTarget, creds);
  }

  private async buildMetadata(method: string): Promise<grpc.Metadata> {
    const meta = new grpc.Metadata();
    if (this.options.apiKey) meta.set("x-api-key", this.options.apiKey);
    if (this.options.bearerTokenProvider) {
      const token = await this.options.bearerTokenProvider();
      if (token) meta.set("authorization", `Bearer ${token}`);
    }
    if (this.options.platformAdminKey) meta.set("x-platform-admin-key", this.options.platformAdminKey);
    if (this.options.oauthClientId) meta.set("x-oauth-client-id", this.options.oauthClientId);
    if (this.options.authHeadersProvider) {
      const custom = await this.options.authHeadersProvider({ method: "GRPC", path: method, transport: "grpc" });
      for (const [k, v] of Object.entries(custom)) meta.set(k.toLowerCase(), v);
    }
    return meta;
  }

  private async invoke<T>(client: any, method: string, req: Record<string, unknown>): Promise<T> {
    const { span, traceparent } = await this.telemetry.startSpan(method, "platform.authz.v1");
    const start = performance.now();
    const meta = await this.buildMetadata(method);
    if (traceparent && meta.get("traceparent").length === 0) meta.set("traceparent", traceparent);
    this.telemetry.logTraceStart(method, "platform.authz.v1", traceparent);
    const deadline = new Date(Date.now() + this.timeoutMs);
    return new Promise<T>((resolve, reject) => {
      client[method](req, meta, { deadline }, (err: grpc.ServiceError | null, resp: T) => {
        const dur = performance.now() - start;
        if (err) {
          let mapped: SentinelError;
          let httpLike = 500;
          if (err.code === grpc.status.UNAUTHENTICATED) { mapped = new SentinelUnauthorizedError(err.details || err.message); httpLike = 401; }
          else if (err.code === grpc.status.PERMISSION_DENIED) { mapped = new SentinelForbiddenError(err.details || err.message); httpLike = 403; }
          else if (err.code === grpc.status.NOT_FOUND) { mapped = new SentinelNotFoundError(err.details || err.message); httpLike = 404; }
          else if (err.code === grpc.status.INVALID_ARGUMENT) { mapped = new SentinelValidationError(err.details || err.message); httpLike = 422; }
          else mapped = new SentinelError(`Sentinel gRPC ${err.code}: ${err.details || err.message}`, err.code);
          this.telemetry.logFailure(method, "platform.authz.v1", dur, mapped, httpLike, span);
          return reject(mapped);
        }
        this.telemetry.logSuccess(method, "platform.authz.v1", dur, span);
        resolve(resp);
      });
    });
  }

  private async invokeJson<T>(client: any, method: string, req: Record<string, unknown>): Promise<T> {
    const res = await this.invoke<{ payload_json: string }>(client, method, req);
    return JSON.parse(res.payload_json) as T;
  }

  private toProtoPrincipal(p: PrincipalInput) {
    return { type: p.type, id: p.id, roles: p.roles ?? [], attributes_json: p.attributes ? JSON.stringify(p.attributes) : "" };
  }
  private toProtoResource(r: ResourceInput) {
    return { type: r.type, id: r.id, parents: r.parents ?? [], attributes_json: r.attributes ? JSON.stringify(r.attributes) : "" };
  }

  async can(appId: string, req: CanRequest): Promise<CanResponse> {
    const r = await this.invoke<any>(this.dataPlane, "CheckCan", {
      app_id: appId,
      principal: this.toProtoPrincipal(req.principal),
      action: req.action,
      resource: this.toProtoResource(req.resource),
      context_json: req.context ? JSON.stringify(req.context) : "",
      additional_entities_json: req.additionalEntities ? JSON.stringify(req.additionalEntities) : "",
      tenant_id: req.tenantId ?? ""
    });
    return {
      allowed: r.allowed,
      decision: r.decision,
      policyVersion: r.policy_version,
      determiningPolicies: r.determining_policies ?? [],
      errors: r.errors ?? [],
      evaluationDurationMs: r.evaluation_duration_ms,
      policyId: r.policy_id,
      tenantId: req.tenantId
    };
  }

  async canBatch(appId: string, req: CanBatchRequest): Promise<CanBatchResponse> {
    const r = await this.invoke<any>(this.dataPlane, "CheckCanBatch", {
      app_id: appId,
      principal: this.toProtoPrincipal(req.principal),
      items: req.items.map((i) => ({ correlation_id: i.correlationId, action: i.action, resource: this.toProtoResource(i.resource) })),
      context_json: req.context ? JSON.stringify(req.context) : "",
      tenant_id: req.tenantId ?? ""
    });
    return {
      policyVersion: r.policy_version,
      results: (r.results ?? []).map((x: any) => ({
        correlationId: x.correlation_id,
        allowed: x.allowed,
        determiningPolicies: x.determining_policies ?? []
      })),
      evaluationDurationMs: r.evaluation_duration_ms,
      policyId: r.policy_id,
      tenantId: req.tenantId
    };
  }

  async permissions(appId: string, req: PermissionsRequest): Promise<PermissionsResponse> {
    const r = await this.invoke<any>(this.dataPlane, "GetPermissions", {
      app_id: appId,
      principal: this.toProtoPrincipal(req.principal),
      resource: this.toProtoResource(req.resource),
      candidate_actions: req.filterActions ?? [],
      context_json: req.context ? JSON.stringify(req.context) : "",
      tenant_id: req.tenantId ?? ""
    });
    return {
      principal: `${req.principal.type}::"${req.principal.id}"`,
      resource: `${req.resource.type}::"${req.resource.id}"`,
      policyVersion: r.policy_version,
      permissions: r.allowed_actions ?? [],
      evaluationDurationMs: r.evaluation_duration_ms,
      policyId: r.policy_id
    };
  }

  async explain(appId: string, req: ExplainRequest): Promise<Record<string, unknown>> {
    const r = await this.invoke<any>(this.dataPlane, "ExplainDecision", {
      app_id: appId,
      principal: this.toProtoPrincipal(req.principal),
      action: req.action,
      resource: this.toProtoResource(req.resource),
      context_json: req.context ? JSON.stringify(req.context) : "",
      additional_entities_json: req.additionalEntities ? JSON.stringify(req.additionalEntities) : "",
      tenant_id: req.tenantId ?? ""
    });
    return JSON.parse(r.explain_json);
  }

  playgroundEvaluate(req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.playground, "Evaluate", { payload_json: JSON.stringify(req) }); }
  playgroundGenerate(req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.playground, "Generate", { payload_json: JSON.stringify(req) }); }

  listPolicies(appId: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListPolicies", { app_id: appId }); }
  createPolicy(appId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "CreatePolicy", { app_id: appId, payload_json: JSON.stringify(req) }); }
  publishPolicyBundle(appId: string, policyId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "PublishPolicyBundle", { app_id: appId, policy_id: policyId, payload_json: JSON.stringify(req) }); }
  listPolicyVersions(appId: string, policyId: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListPolicyVersions", { app_id: appId, policy_id: policyId }); }
  getPolicyVersion(appId: string, policyId: string, version: number) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "GetPolicyVersion", { app_id: appId, policy_id: policyId, version }); }
  activatePolicyVersion(appId: string, policyId: string, version: number, req: { reason: string }) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "ActivatePolicyVersion", { app_id: appId, policy_id: policyId, version, payload_json: JSON.stringify(req) }); }
  listPolicyActivations(appId: string, policyId?: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListPolicyActivations", { app_id: appId, policy_id: policyId ?? "" }); }
  generatePolicy(appId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "GeneratePolicy", { app_id: appId, payload_json: JSON.stringify(req) }); }

  listTenants(appId: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListTenants", { app_id: appId }); }
  registerTenant(appId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "RegisterTenant", { app_id: appId, payload_json: JSON.stringify(req) }); }
  assignTenantPolicy(appId: string, tenantId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "AssignTenantPolicy", { app_id: appId, tenant_id: tenantId, payload_json: JSON.stringify(req) }); }

  syncEntities(appId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "SyncEntities", { app_id: appId, payload_json: JSON.stringify(req) }); }
  listEntities(appId: string, entityType?: string, tenantId?: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListEntities", { app_id: appId, entity_type: entityType ?? "", tenant_id: tenantId ?? "" }); }
  registerServicePrincipal(appId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "RegisterServicePrincipal", { app_id: appId, payload_json: JSON.stringify(req) }); }
  listM2mClients(appId: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListM2mClients", { app_id: appId }); }

  listRoleGrants(appId: string, tenantId?: string) { return this.invokeJson<unknown[]>(this.controlPlane, "ListRoleGrants", { app_id: appId, tenant_id: tenantId ?? "" }); }
  grantPermanentRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "GrantPermanentRole", { app_id: appId, principal_type: principalType, principal_id: principalId, payload_json: JSON.stringify(req) }); }
  grantTemporaryRole(appId: string, principalType: string, principalId: string, req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.controlPlane, "GrantTemporaryRole", { app_id: appId, principal_type: principalType, principal_id: principalId, payload_json: JSON.stringify(req) }); }
  async revokeRoleGrant(appId: string, principalType: string, principalId: string, grantId: string) {
    return (await this.invoke<{ success: boolean }>(this.controlPlane, "RevokeRoleGrant", { app_id: appId, principal_type: principalType, principal_id: principalId, grant_id: grantId })).success;
  }

  queryAppAudit(appId: string, filter?: { tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }) {
    return this.invokeJson<Record<string, unknown>>(this.controlPlane, "QueryAppAuditTrail", {
      app_id: appId, tenant_id: filter?.tenantId ?? "", category: filter?.category ?? "", outcome: filter?.outcome ?? "", search: filter?.search ?? "", limit: filter?.limit ?? 200
    });
  }

  listApiKeys(appId: string) { return this.invokeJson<AppKeyMetadata[]>(this.controlPlane, "ListAppApiKeys", { app_id: appId }); }
  createApiKey(appId: string, req: CreateAppKeyRequest) { return this.invokeJson<CreateAppKeyResponse>(this.controlPlane, "CreateAppApiKey", { app_id: appId, payload_json: JSON.stringify(req) }); }
  registerExternalApiKey(appId: string, req: RegisterExternalAppKeyRequest) { return this.invokeJson<AppKeyMetadata>(this.controlPlane, "RegisterExternalAppApiKey", { app_id: appId, payload_json: JSON.stringify(req) }); }
  updateApiKeyPolicy(appId: string, keyId: string, policy: AppKeyPolicy) { return this.invokeJson<AppKeyMetadata>(this.controlPlane, "UpdateAppApiKeyPolicy", { app_id: appId, key_id: keyId, payload_json: JSON.stringify({ policy }) }); }
  async revokeApiKey(appId: string, keyId: string) {
    return (await this.invoke<{ success: boolean }>(this.controlPlane, "RevokeAppApiKey", { app_id: appId, key_id: keyId })).success;
  }

  listApps() { return this.invokeJson<unknown[]>(this.admin, "ListApps", {}); }
  registerApp(req: Record<string, unknown>) { return this.invokeJson<Record<string, unknown>>(this.admin, "RegisterApp", { payload_json: JSON.stringify(req) }); }
  queryGlobalAudit(filter?: { appId?: string; tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }) {
    return this.invokeJson<Record<string, unknown>>(this.admin, "QueryGlobalAuditTrail", {
      app_id: filter?.appId ?? "", tenant_id: filter?.tenantId ?? "", category: filter?.category ?? "", outcome: filter?.outcome ?? "", search: filter?.search ?? "", limit: filter?.limit ?? 200
    });
  }
  getSystemHealth() { return this.invokeJson<Record<string, unknown>>(this.admin, "GetSystemHealth", {}); }

  close(): void {
    this.dataPlane.close();
    this.controlPlane.close();
    this.admin.close();
    this.playground.close();
  }
}
