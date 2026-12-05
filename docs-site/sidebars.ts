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
        'developers/hierarchical-org-example',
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
        'sdks/dotnet',
        'sdks/java',
        'sdks/nodejs',
        'sdks/python',
        'sdks/rust',
      ],
    },
  ],
};

export default sidebars;
