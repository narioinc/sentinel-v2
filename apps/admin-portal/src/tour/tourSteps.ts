export type TourScreenId =
  | "welcome"
  | "versions"
  | "tenants"
  | "principals"
  | "keys"
  | "agent-mesh"
  | "enterprise"
  | "org"
  | "audit";

export interface SpotlightStep {
  id: string;
  screen: TourScreenId;
  target?: string; // CSS selector, typically [data-tour="..."]
  title: string;
  description: string;
  placement?: "right" | "bottom" | "left" | "top" | "center";
}

export const SCREEN_LABELS: Record<TourScreenId, string> = {
  welcome: "Welcome to Sentinel",
  versions: "Policy Versions",
  tenants: "Tenants & Profiles",
  principals: "M2M & JIT Roles",
  keys: "API Keys",
  "agent-mesh": "Agent Mesh",
  enterprise: "Enterprise Suite",
  org: "Members & Access",
  audit: "Audit Trail"
};

export const TOUR_STEPS_BY_SCREEN: Record<TourScreenId, SpotlightStep[]> = {
  welcome: [
    {
      id: "welcome-app-switcher",
      screen: "welcome",
      target: '[data-testid="app-switcher-trigger"]',
      title: "Switch or Register Applications",
      description:
        "Use the application switcher to move between your registered services, check active policy versions, or register a new application.",
      placement: "right"
    },
    {
      id: "welcome-sidebar",
      screen: "welcome",
      target: '[data-testid="sentinel-sidebar"]',
      title: "Application & Organization Navigation",
      description:
        "Everything for the selected app—policies, tenants, JIT roles, API keys, and Agent Mesh—lives here alongside org-wide access and audit logs.",
      placement: "right"
    },
    {
      id: "welcome-topbar",
      screen: "welcome",
      target: '[data-testid="topbar-theme-toggle"]',
      title: "Light & Dark Mode + Contextual Tours",
      description:
        "Switch between Light and Dark themes anytime here. You can also replay a screen's spotlight guide from the help button right next to it.",
      placement: "bottom"
    }
  ],
  versions: [
    {
      id: "versions-list",
      screen: "versions",
      target: '[data-tour="versions-sidebar"]',
      title: "Immutable Policy Versions & Profiles",
      description:
        "Select a policy profile, inspect immutable bundle versions, publish new releases, or roll back instantly to any previous version with an audit reason.",
      placement: "right"
    },
    {
      id: "versions-mode-toggle",
      screen: "versions",
      target: '[data-tour="versions-toolbar"]',
      title: "Switch Between Code & Visual Modes",
      description:
        "Inspect Cedar policies and schemas in the Monaco editor, or switch to Visual mode to explore interactive policy cards, access matrices, and entity graphs.",
      placement: "bottom"
    }
  ],
  tenants: [
    {
      id: "tenants-workspace",
      screen: "tenants",
      target: '[data-tour="main-workspace"]',
      title: "Multi-Tenant Policy Profiles",
      description:
        "Create named policy profiles (such as strict compliance tiers) and map individual customer tenants to the exact policy profile and version they should evaluate.",
      placement: "center"
    }
  ],
  principals: [
    {
      id: "principals-jit",
      screen: "principals",
      target: '[data-tour="jit-grant-panel"]',
      title: "Time-Bound Temporary (JIT) Roles",
      description:
        "Grant short-lived elevated roles with a mandatory ticket justification. Access revokes automatically at the exact millisecond expiresAtUtc passes.",
      placement: "right"
    }
  ],
  keys: [
    {
      id: "keys-workspace",
      screen: "keys",
      target: '[data-tour="main-workspace"]',
      title: "Scoped Application API Keys",
      description:
        "Issue least-privilege API keys for SDKs, CI pipelines, or sidecar proxies using presets like AuthorizeOnly, or bring your own external key hashes.",
      placement: "center"
    }
  ],
  "agent-mesh": [
    {
      id: "agent-mesh-workspace",
      screen: "agent-mesh",
      target: '[data-tour="main-workspace"]',
      title: "Sentinel Agent Mesh Control Plane",
      description:
        "Define authorization boundaries for AI agents calling MCP tools or A2A peers. Visualize topology, enroll agents with 1-click proxy YAML, enforce guardrails, and simulate calls.",
      placement: "center"
    }
  ],
  enterprise: [
    {
      id: "enterprise-workspace",
      screen: "enterprise",
      target: '[data-tour="main-workspace"]',
      title: "Enterprise Governance Suite",
      description:
        "Manage Break-Glass JIT approvals, automated policy test suites, periodic access reviews, blast-radius analytics, GitOps promotions, and SIEM webhooks.",
      placement: "center"
    }
  ],
  org: [
    {
      id: "org-workspace",
      screen: "org",
      target: '[data-tour="main-workspace"]',
      title: "Organization Members, Policies & SSO",
      description:
        "Manage portal admins and developers, configure fine-grained console access policies, and connect OIDC or SAML 2.0 identity providers.",
      placement: "center"
    }
  ],
  audit: [
    {
      id: "audit-workspace",
      screen: "audit",
      target: '[data-tour="main-workspace"]',
      title: "Organization Audit Trail",
      description:
        "Search and filter immutable records of policy publications, activations, rollbacks, role grants, and authorization evaluations across all applications.",
      placement: "center"
    }
  ]
};
