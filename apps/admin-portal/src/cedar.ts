export interface SystemCapabilitiesDto {
  edition: "oss" | "enterprise" | string;
  licenseStatus: string;
  licensedOrg?: string | null;
  licenseExpiresAtUtc?: string | null;
  features: string[];
}

export interface AppMetrics24hDto {
  totalChecks: number;
  allowedCount: number;
  deniedCount: number;
}

export interface AppSummaryDto {
  appId: string;
  namespace: string;
  displayName: string;
  description?: string;
  engineType: string;
  activeVersion: number;
  latestVersion: number;
  totalVersions: number;
  isRolledBack: boolean;
  createdAtUtc: string;
  updatedAtUtc: string;
  metrics24h: AppMetrics24hDto;
}

export interface PolicyVersionSummaryDto {
  version: number;
  isActive: boolean;
  isLatest: boolean;
  changeNotes?: string;
  checksumSha256: string;
  createdBy: string;
  createdAtUtc: string;
}

export interface PolicyVersionDetailDto extends PolicyVersionSummaryDto {
  appId: string;
  namespace: string;
  schema: string;
  policies: string;
  registeredEntityTypes: string[];
  registeredActions: string[];
}

export interface ActivationHistoryDto {
  activationId: number;
  appId: string;
  fromVersion: number;
  toVersion: number;
  actionType: string;
  reason: string;
  actedBy: string;
  actedAtUtc: string;
}

export interface RoleGrantDto {
  grantId: string;
  appId: string;
  principalType: string;
  principalId: string;
  roleId: string;
  grantType: "Permanent" | "Temporary";
  status: "Active" | "Expired" | "Revoked";
  validFromUtc: string;
  expiresAtUtc?: string;
  remainingSeconds?: number;
  reason?: string;
  grantedBy: string;
  updatedAtUtc: string;
}

export interface AuditTrailEventDto {
  eventId: string;
  timestampUtc: string;
  appId: string;
  category: "PolicyChange" | "PolicyEvaluation" | "RoleGrant";
  eventType: string;
  actorOrPrincipal: string;
  action?: string;
  resource?: string;
  policyVersion?: number;
  outcome: string;
  summary: string;
  determiningPolicies: string[];
  durationMs?: number;
  tenantId?: string;
  policyId?: string;
}

export interface AppPolicySummaryDto {
  appId: string;
  policyId: string;
  displayName: string;
  description?: string;
  activeVersion: number;
  latestVersion: number;
  totalVersions: number;
  isDefault: boolean;
  isRolledBack: boolean;
  assignedTenantCount: number;
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface AppTenantSummaryDto {
  appId: string;
  tenantId: string;
  displayName: string;
  assignedPolicyId: string;
  pinnedVersion?: number;
  effectivePolicyVersion: number;
  status: "Active" | "Suspended";
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface AppKeyPolicyStatementDto {
  effect: "Allow" | "Deny";
  resources: string[];
  actions: string[];
}

export interface AppKeyPolicyDto {
  statements: AppKeyPolicyStatementDto[];
}

export interface AppKeyMetadataDto {
  keyId: string;
  appId: string;
  name: string;
  keyPrefix: string;
  scope: string;
  policy: AppKeyPolicyDto;
  status: "Active" | "Expired" | "Revoked";
  storageProvider: string;
  createdBy: string;
  createdAtUtc: string;
  expiresAtUtc: string;
  revokedAtUtc?: string;
  lastUsedAtUtc?: string;
}

export interface CreateAppKeyResponse {
  metadata: AppKeyMetadataDto;
  plainTextKey: string;
  oneTimeNotice: string;
}

export interface PublicOidcProviderDto {
  providerId: string;
  displayName: string;
  providerType: string;
}

export interface PublicSamlProviderDto {
  providerId: string;
  displayName: string;
  providerType: string;
}

export interface AuthBootstrapStatusDto {
  initialized: boolean;
  orgId?: string;
  orgName?: string;
  oidcProviders: PublicOidcProviderDto[];
  samlProviders?: PublicSamlProviderDto[];
}

export interface AuthenticatedUserDto {
  userId: string;
  orgId: string;
  orgName: string;
  email: string;
  displayName: string;
  role: "Admin" | "Developer";
  authProvider: string;
  totpEnabled: boolean;
  mustChangePassword: boolean;
  assignedAppIds: string[];
  assignedAccessPolicyIds: string[];
  effectiveAccessPolicy?: AppKeyPolicyDto;
}

export interface LoginResponse {
  authenticated: boolean;
  mfaRequired: boolean;
  mfaChallengeToken?: string;
  accessToken?: string;
  user?: AuthenticatedUserDto;
}

export interface EnrollTwoFactorResponse {
  manualEntryKey: string;
  formattedManualKey: string;
  otpAuthUri: string;
  issuer: string;
  accountLabel: string;
}

export interface ConfirmTwoFactorResponse {
  enabled: boolean;
  recoveryCodes: string[];
  notice: string;
}

export interface OrgUserDto {
  userId: string;
  orgId: string;
  email: string;
  displayName: string;
  role: "Admin" | "Developer";
  status: "Active" | "Disabled";
  authProvider: string;
  totpEnabled: boolean;
  assignedAppIds: string[];
  assignedAccessPolicyIds: string[];
  createdBy: string;
  createdAtUtc: string;
  lastLoginAtUtc?: string;
}

export interface SentinelAccessPolicyDto {
  accessPolicyId: string;
  orgId: string;
  displayName: string;
  description?: string;
  policy: AppKeyPolicyDto;
  isSystemDefault: boolean;
  assignedDeveloperCount: number;
  createdBy: string;
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface OidcProviderDto {
  providerId: string;
  orgId: string;
  displayName: string;
  providerType: string;
  issuerUrl: string;
  clientId: string;
  hasClientSecret: boolean;
  scopes: string;
  enabled: boolean;
  autoProvisionUsers: boolean;
  defaultAppIds: string[];
  defaultAccessPolicyIds: string[];
  groupClaimName?: string;
  createdAtUtc: string;
  updatedAtUtc: string;
}

export interface AuditTrailSummaryDto {
  totalEvents: number;
  policyChangeCount: number;
  policyEvaluationCount: number;
  roleGrantCount: number;
  allowedEvaluations: number;
  deniedEvaluations: number;
  avgEvaluationDurationMs: number;
}

export interface AuditTrailResponseDto {
  summary: AuditTrailSummaryDto;
  events: AuditTrailEventDto[];
}

export interface ComponentHealthDto {
  name: string;
  category: string;
  status: "Healthy" | "Degraded" | "Disabled" | "Unhealthy";
  latencyMs: number;
  summary: string;
  metadata: Record<string, string>;
}

export interface SystemHealthDashboardDto {
  overallStatus: "Healthy" | "Degraded" | "Unhealthy";
  serverRole: string;
  runtimeVersion: string;
  cedarLanguageVersion: string;
  checkedAtUtc: string;
  uptimeSeconds: number;
  workingSetMb: number;
  registeredAppsCount: number;
  compiledBundlesCount: number;
  components: ComponentHealthDto[];
}

export function registerCedarLanguage(monaco: any): void {
  if (monaco.languages.getLanguages().some((l: any) => l.id === "cedar")) {
    return;
  }

  monaco.languages.register({ id: "cedar" });
  monaco.languages.setMonarchTokensProvider("cedar", {
    keywords: [
      "permit", "forbid", "when", "unless", "in", "is", "has", "like",
      "if", "then", "else", "true", "false", "namespace", "entity",
      "action", "appliesTo", "type", "principal", "resource", "context",
      "contains", "containsAll", "containsAny", "isInRange", "ip", "decimal"
    ],
    typeKeywords: ["String", "Long", "Bool", "Set", "ipaddr", "Action", "Role", "User"],
    tokenizer: {
      root: [
        [/\/\/.*$/, "comment"],
        [/@[a-zA-Z_]\w*/, "annotation"],
        [/"/, { token: "string.quote", bracket: "@open", next: "@string" }],
        [/\?[a-zA-Z_]\w*/, "variable.parameter"],
        [/::/, "delimiter"],
        [/[a-zA-Z_]\w*/, { cases: { "@keywords": "keyword", "@typeKeywords": "type", "@default": "identifier" } }],
        [/\d+/, "number"],
        [/[{}()\[\]]/, "@brackets"],
        [/[=><!&|+\-*/]+/, "operator"]
      ],
      string: [
        [/[^\\"]+/, "string"],
        [/\\./, "string.escape"],
        [/"/, { token: "string.quote", bracket: "@close", next: "@pop" }]
      ]
    }
  });
}
