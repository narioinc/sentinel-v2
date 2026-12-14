import { GrpcSentinelTransport } from "./grpcTransport.js";
import { HttpSentinelTransport } from "./httpTransport.js";
import { SentinelTelemetryHelper, createConsoleLogger } from "./telemetry.js";
import {
  AppKeyPolicy,
  CanBatchRequest,
  CanRequest,
  CreateAppKeyRequest,
  ExplainRequest,
  ISentinelTransport,
  PermissionsRequest,
  RegisterExternalAppKeyRequest,
  SentinelClientOptions
} from "./types.js";

export * from "./types.js";
export {
  DELEGATION_HEADER,
  DelegationChain,
  DelegationError,
  type DelegationChainPayload,
  type StartDelegationOptions,
} from "./delegation.js";

export { createConsoleLogger } from "./telemetry.js";

export class SentinelClient {
  private readonly transport: ISentinelTransport;
  private readonly defaultAppId?: string;

  constructor(options: SentinelClientOptions) {
    this.defaultAppId = options.defaultAppId;
    const telemetry = new SentinelTelemetryHelper(options);
    telemetry.logInitialized(options);
    this.transport =
      options.transport === "grpc"
        ? new GrpcSentinelTransport(options, telemetry)
        : new HttpSentinelTransport(options, telemetry);
  }

  private resolveAppId(appId?: string): string {
    const resolved = appId ?? this.defaultAppId;
    if (!resolved) throw new Error("An appId must be provided on the call or via SentinelClientOptions.defaultAppId.");
    return resolved;
  }

  readonly authz = {
    can: (req: CanRequest, appId?: string) => this.transport.can(this.resolveAppId(appId), req),
    canBatch: (req: CanBatchRequest, appId?: string) => this.transport.canBatch(this.resolveAppId(appId), req),
    permissions: (req: PermissionsRequest, appId?: string) => this.transport.permissions(this.resolveAppId(appId), req),
    explain: (req: ExplainRequest, appId?: string) => this.transport.explain(this.resolveAppId(appId), req)
  };

  readonly policies = {
    list: (appId?: string) => this.transport.listPolicies(this.resolveAppId(appId)),
    create: (req: Record<string, unknown>, appId?: string) => this.transport.createPolicy(this.resolveAppId(appId), req),
    publishBundle: (req: Record<string, unknown>, policyId = "default", appId?: string) => this.transport.publishPolicyBundle(this.resolveAppId(appId), policyId, req),
    listVersions: (policyId = "default", appId?: string) => this.transport.listPolicyVersions(this.resolveAppId(appId), policyId),
    getVersion: (version: number, policyId = "default", appId?: string) => this.transport.getPolicyVersion(this.resolveAppId(appId), policyId, version),
    activateVersion: (version: number, reason: string, policyId = "default", appId?: string) => this.transport.activatePolicyVersion(this.resolveAppId(appId), policyId, version, { reason }),
    listActivations: (policyId?: string, appId?: string) => this.transport.listPolicyActivations(this.resolveAppId(appId), policyId),
    generate: (req: Record<string, unknown>, appId?: string) => this.transport.generatePolicy(this.resolveAppId(appId), req)
  };

  readonly tenants = {
    list: (appId?: string) => this.transport.listTenants(this.resolveAppId(appId)),
    register: (req: Record<string, unknown>, appId?: string) => this.transport.registerTenant(this.resolveAppId(appId), req),
    assignPolicy: (tenantId: string, req: Record<string, unknown>, appId?: string) => this.transport.assignTenantPolicy(this.resolveAppId(appId), tenantId, req)
  };

  readonly entities = {
    sync: (req: Record<string, unknown>, appId?: string) => this.transport.syncEntities(this.resolveAppId(appId), req),
    list: (entityType?: string, tenantId?: string, appId?: string) => this.transport.listEntities(this.resolveAppId(appId), entityType, tenantId),
    registerServicePrincipal: (req: Record<string, unknown>, appId?: string) => this.transport.registerServicePrincipal(this.resolveAppId(appId), req),
    listM2mClients: (appId?: string) => this.transport.listM2mClients(this.resolveAppId(appId))
  };

  readonly roles = {
    listGrants: (tenantId?: string, appId?: string) => this.transport.listRoleGrants(this.resolveAppId(appId), tenantId),
    grantPermanent: (principalType: string, principalId: string, req: Record<string, unknown>, appId?: string) => this.transport.grantPermanentRole(this.resolveAppId(appId), principalType, principalId, req),
    grantTemporary: (principalType: string, principalId: string, req: Record<string, unknown>, appId?: string) => this.transport.grantTemporaryRole(this.resolveAppId(appId), principalType, principalId, req),
    revokeGrant: (principalType: string, principalId: string, grantId: string, appId?: string) => this.transport.revokeRoleGrant(this.resolveAppId(appId), principalType, principalId, grantId)
  };

  readonly audit = {
    queryApp: (filter?: { tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }, appId?: string) =>
      this.transport.queryAppAudit(this.resolveAppId(appId), filter)
  };

  readonly apiKeys = {
    list: (appId?: string) => this.transport.listApiKeys(this.resolveAppId(appId)),
    create: (req: CreateAppKeyRequest, appId?: string) => this.transport.createApiKey(this.resolveAppId(appId), req),
    registerExternal: (req: RegisterExternalAppKeyRequest, appId?: string) => this.transport.registerExternalApiKey(this.resolveAppId(appId), req),
    updatePolicy: (keyId: string, policy: AppKeyPolicy, appId?: string) => this.transport.updateApiKeyPolicy(this.resolveAppId(appId), keyId, policy),
    revoke: (keyId: string, appId?: string) => this.transport.revokeApiKey(this.resolveAppId(appId), keyId)
  };

  readonly admin = {
    listApps: () => this.transport.listApps(),
    registerApp: (req: Record<string, unknown>) => this.transport.registerApp(req),
    queryGlobalAudit: (filter?: { appId?: string; tenantId?: string; category?: string; outcome?: string; search?: string; limit?: number }) =>
      this.transport.queryGlobalAudit(filter),
    getSystemHealth: () => this.transport.getSystemHealth()
  };

  readonly playground = {
    evaluate: (req: Record<string, unknown>) => this.transport.playgroundEvaluate(req),
    generate: (req: Record<string, unknown>) => this.transport.playgroundGenerate(req)
  };

  close(): void {
    this.transport.close();
  }
}
