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
