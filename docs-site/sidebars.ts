import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
  introSidebar: ['intro'],
  developerSidebar: [
    {
      type: 'category',
      label: 'Developer Integration Guide',
      collapsed: false,
      items: [
        'developers/quickstart',
        'developers/modeling-cedar-dsl',
        'developers/integrating-can-and-permissions',
        'developers/debugging-explain-and-playground',
        'developers/ai-nl-to-cedar',
        'developers/m2m-and-temporary-roles',
        'developers/multi-tenant-app-policies',
        'developers/extensible-auth-and-byok',
        'developers/protecting-graphql-apis',
        {
          type: 'category',
          label: 'API Entities Reference',
          collapsed: false,
          items: [
            'developers/api-entities/api-entities-applications',
            'developers/api-entities/api-entities-schemas-policies',
            'developers/api-entities/api-entities-tenants',
            'developers/api-entities/api-entities-principals-roles',
            'developers/api-entities/api-entities-audit-decisions',
          ],
        },
      ],
    },
  ],
  adminSidebar: [
    {
      type: 'category',
      label: 'Cloud & Platform Administrator Guide',
      collapsed: false,
      items: [
        'administrators/architecture-and-clustering',
        'administrators/scaling-and-sizing',
        'administrators/kubernetes-helm-byoi',
        'administrators/docker-compose-cluster',
        {
          type: 'category',
          label: 'Platform Admin Portal',
          collapsed: false,
          items: [
            'administrators/portal/admin-portal-policy-versions',
            'administrators/portal/admin-portal-tenants',
            'administrators/portal/admin-portal-m2m-jit',
            'administrators/portal/admin-portal-audit-trail',
            'administrators/portal/admin-portal-system-health',
            'administrators/portal/admin-portal-orgs-auth',
          ],
        },
        {
          type: 'category',
          label: 'Containers, Audit API & Health Probes',
          collapsed: false,
          items: [
            'administrators/operations/ops-distroless-containers',
            'administrators/operations/ops-audit-trail-api',
            'administrators/operations/ops-health-probes-security',
            'administrators/operations/ops-opentelemetry-jaeger',
            'administrators/operations/ops-governance-siem-scim',
          ],
        },
      ],
    },
  ],
  sdkSidebar: [
    {
      type: 'category',
      label: 'Client SDKs (HTTP & gRPC)',
      collapsed: false,
      items: [
        'sdks/overview',
        {
          type: 'category',
          label: '.NET (C#) SDK',
          collapsed: false,
          items: ['sdks/dotnet', 'sdks/dotnet-aspnet-core'],
        },
        {
          type: 'category',
          label: 'Java 21 SDK',
          collapsed: false,
          items: ['sdks/java', 'sdks/java-spring-boot'],
        },
        {
          type: 'category',
          label: 'Node.js (TypeScript) SDK',
          collapsed: false,
          items: ['sdks/nodejs', 'sdks/nodejs-express'],
        },
        {
          type: 'category',
          label: 'Python SDK',
          collapsed: false,
          items: ['sdks/python', 'sdks/python-fastapi-flask'],
        },
        {
          type: 'category',
          label: 'Rust SDK',
          collapsed: false,
          items: ['sdks/rust', 'sdks/rust-axum'],
        },
      ],
    },
  ],
  proxySidebar: [
    {
      type: 'category',
      label: 'Sidecar Proxy (sentinel-proxy)',
      collapsed: false,
      items: [
        'proxy/overview',
        {
          type: 'category',
          label: 'Getting Started',
          collapsed: false,
          items: [
            'proxy/getting-started-docker-compose',
            'proxy/getting-started-kubernetes',
          ],
        },
        {
          type: 'category',
          label: 'Configuration Reference',
          collapsed: false,
          items: [
            'proxy/data-sources',
            'proxy/transforms-and-routing',
            'proxy/cli-reference',
          ],
        },
        {
          type: 'category',
          label: 'Real-World Use Cases',
          collapsed: false,
          items: [
            'proxy/examples/multi-tenant-saas-dam',
            'proxy/examples/healthcare-fhir-abac',
            'proxy/examples/b2b-legacy-erp-gateway',
          ],
        },
      ],
    },
  ],
  examplesSidebar: [
    {
      type: 'category',
      label: 'Examples & Industry Blueprints',
      collapsed: false,
      items: [
        'examples/overview',
        'examples/hierarchical-org-example',
        'examples/fintech-wire-transfer-sod',
        'examples/healthcare-ehr-breakglass',
        'examples/cloud-devops-change-freeze',
        'examples/ecommerce-marketplace-vendors',
        'examples/media-drm-embargo-licensing',
        'examples/insurance-claims-fraud-hold',
        'examples/iot-smart-grid-ot-control',
        'examples/legal-ma-ethical-walls',
      ],
    },
  ],
  consoleSidebar: [
    {
      type: 'category',
      label: 'Admin & Developer Console',
      collapsed: false,
      items: [
        'console/overview-and-onboarding',
        'console/applications-and-policies',
        'console/tenants-principals-and-keys',
        'console/organization-users-and-sso',
        'console/org-audit-trail',
        'console/policy-playground',
        'console/enterprise-suite',
      ],
    },
  ],
  agentMeshSidebar: [
    {
      type: 'category',
      label: 'Sentinel Agent Mesh',
      collapsed: false,
      items: [
        'agent-mesh/overview',
        'agent-mesh/quickstart-and-enrollment',
        'agent-mesh/integrating-existing-agents',
        'agent-mesh/proxy-mcp-and-a2a',
        {
          type: 'category',
          label: 'SDK Integration (Delegation & Runtime)',
          collapsed: false,
          items: [
            'agent-mesh/sdks/overview',
            'agent-mesh/sdks/python',
            'agent-mesh/sdks/nodejs',
            'agent-mesh/sdks/dotnet',
            'agent-mesh/sdks/java',
            'agent-mesh/sdks/rust',
          ],
        },
        'agent-mesh/console-agent-mesh',
        'agent-mesh/enterprise-governance',
        {
          type: 'category',
          label: 'Examples & Real-Life Walkthroughs',
          collapsed: false,
          items: [
            'agent-mesh/examples/overview',
            'agent-mesh/examples/customer-support-hitl-refund',
            'agent-mesh/examples/autonomous-devops-release-pipeline',
            'agent-mesh/examples/partner-fulfillment-sandbox-quarantine',
          ],
        },
      ],
    },
  ],
};

export default sidebars;
