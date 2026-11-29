export interface EntityRefDto {
  type: string;
  id: string;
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

export interface GenerateCedarResponse {
  appId: string;
  namespace: string;
  persisted: boolean;
  compilerValidated: boolean;
  generationSource: string;
  repairIterationsUsed: number;
  generatedSchema: string;
  generatedPolicies: string;
  explanation: string[];
}

export interface DecisionTreeNodeDto {
  nodeId: string;
  nodeType: string;
  label: string;
  operator?: string;
  evaluatedResult: boolean;
  isOnCausalPath: boolean;
  policyId?: string;
  effect?: "Permit" | "Forbid";
  detail?: string;
  resolvedValues?: Record<string, unknown>;
  children?: DecisionTreeNodeDto[];
}

export interface PolicyEvaluationTraceDto {
  policyId: string;
  effect: string;
  matched: boolean;
  traceOutcome: string;
  sourceSnippet: string;
  errors: string[];
}

export interface ExplainResponse {
  allowed: boolean;
  decision: "Allow" | "Deny";
  resolutionOutcome: string;
  summary: string;
  policyVersion: number;
  isDraftSimulation: boolean;
  determiningPolicies: string[];
  policyTraces: PolicyEvaluationTraceDto[];
  hydratedSnapshot: {
    principal: { uid: string; source: string; parents: string[]; attributes: Record<string, unknown> };
    resource: { uid: string; source: string; parents: string[]; attributes: Record<string, unknown> };
    context: Record<string, unknown>;
    activeTemporaryRoles: string[];
    recentlyExpiredRoles: string[];
  };
  decisionTree: DecisionTreeNodeDto;
  evaluationDurationMs: number;
}

export interface PlaygroundEvaluateResponse {
  allowed: boolean;
  decision: "Allow" | "Deny";
  resolutionOutcome: string;
  summary: string;
  determiningPolicies: string[];
  compilerWarningsOrErrors: string[];
  decisionTree: DecisionTreeNodeDto;
  evaluationDurationMs: number;
}

/**
 * Registers custom Monarch syntax highlighting for Cedar (.cedar and .cedarschema) on a Monaco instance.
 */
export function registerCedarLanguage(monaco: any): void {
  if (monaco.languages.getLanguages().some((l: any) => l.id === "cedar")) {
    return;
  }

  monaco.languages.register({ id: "cedar" });
  monaco.languages.setMonarchTokensProvider("cedar", {
    keywords: [
      "permit",
      "forbid",
      "when",
      "unless",
      "in",
      "is",
      "has",
      "like",
      "if",
      "then",
      "else",
      "true",
      "false",
      "namespace",
      "entity",
      "action",
      "appliesTo",
      "type",
      "principal",
      "resource",
      "context",
      "contains",
      "containsAll",
      "containsAny",
      "isInRange",
      "ip",
      "decimal"
    ],
    typeKeywords: ["String", "Long", "Bool", "Set", "ipaddr", "Action", "Role", "User"],
    tokenizer: {
      root: [
        [/\/\/.*$/, "comment"],
        [/@[a-zA-Z_]\w*/, "annotation"],
        [/"([^"\\]|\\.)*$/, "string.invalid"],
        [/"/, { token: "string.quote", bracket: "@open", next: "@string" }],
        [/\?[a-zA-Z_]\w*/, "variable.parameter"],
        [/::/, "delimiter"],
        [
          /[a-zA-Z_]\w*/,
          {
            cases: {
              "@keywords": "keyword",
              "@typeKeywords": "type",
              "@default": "identifier"
            }
          }
        ],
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
