import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';
import {themes as prismThemes} from 'prism-react-renderer';

const config: Config = {
  title: 'Sentinel Access Control',
  tagline: 'Multi-Tenant Access Control & Cedar Authorization Platform (Sentinel v2) for Application Developers & Cloud Administrators',
  favicon: 'img/logo.svg',
  url: 'https://narioinc.github.io',
  baseUrl: process.env.DOCS_BASE_URL || (process.env.GITHUB_ACTIONS ? '/sentinel-v2/' : '/'),
  trailingSlash: false,
  organizationName: 'narioinc',
  projectName: 'sentinel-v2',
  onBrokenLinks: 'throw',
  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: 'throw',
    },
  },
  themes: ['@docusaurus/theme-mermaid'],
  clientModules: [
    './src/clientModules/mermaidD3Fix.ts',
    './src/clientModules/mermaidZoom.ts',
  ],
  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },
  presets: [
    [
      'classic',
      {
        docs: {
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],
  themeConfig: {
    colorMode: {
      defaultMode: 'light',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'SENTINEL',
      logo: {
        alt: 'Sentinel Prism Gate Logo',
        src: 'img/logo.svg',
      },
      items: [
        {
          to: '/',
          label: 'Overview',
          position: 'left',
          activeBaseRegex: '^/$',
        },
        {
          type: 'dropdown',
          label: 'Sentinel Access Control',
          position: 'left',
          items: [
            {
              type: 'docSidebar',
              sidebarId: 'developerSidebar',
              label: 'Developer Guide',
            },
            {
              type: 'docSidebar',
              sidebarId: 'sdkSidebar',
              label: 'Client SDKs (HTTP & gRPC)',
            },
            {
              type: 'docSidebar',
              sidebarId: 'proxySidebar',
              label: 'Sidecar Proxy (sentinel-proxy)',
            },
            {
              type: 'docSidebar',
              sidebarId: 'examplesSidebar',
              label: 'Examples & Blueprints',
            },
            {
              type: 'docSidebar',
              sidebarId: 'consoleSidebar',
              label: 'Admin & Developer Console',
            },
            {
              type: 'docSidebar',
              sidebarId: 'adminSidebar',
              label: 'Cloud Admin Guide',
            },
          ],
        },
        {
          type: 'docSidebar',
          sidebarId: 'agentMeshSidebar',
          label: 'Sentinel Agent Mesh',
          position: 'left',
        },
        {
          href: 'https://github.com/narioinc/sentinel-v2',
          label: 'GitHub',
          position: 'right',
        },
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {
          title: 'Application Developers',
          items: [
            { label: 'Onboarding & Quickstart', to: '/developers/quickstart' },
            { label: 'Cedar RBAC & ABAC Modeling', to: '/developers/modeling-cedar-dsl' },
            { label: 'Integrating /can & /permissions', to: '/developers/integrating-can-and-permissions' },
            { label: 'Debugging with /explain & Playground', to: '/developers/debugging-explain-and-playground' },
          ],
        },
        {
          title: 'Cloud & Platform Administrators',
          items: [
            { label: 'Clustered HA Architecture', to: '/administrators/architecture-and-clustering' },
            { label: 'Kubernetes & BYOI Helm Chart', to: '/administrators/kubernetes-helm-byoi' },
            { label: 'Clustered Docker Compose', to: '/administrators/docker-compose-cluster' },
            { label: 'Admin Portal & Rollback', to: '/administrators/portal/admin-portal-policy-versions' },
            { label: 'Distroless Containers & Security', to: '/administrators/operations/ops-distroless-containers' },
          ],
        },
        {
          title: 'Sidecar Proxy',
          items: [
            { label: 'Overview', to: '/proxy/overview' },
            { label: 'Docker Compose Quickstart', to: '/proxy/getting-started-docker-compose' },
            { label: 'Kubernetes Native Sidecar', to: '/proxy/getting-started-kubernetes' },
            { label: 'Data Sources & Transforms', to: '/proxy/data-sources' },
          ],
        },
        {
          title: 'Sentinel Agent Mesh',
          items: [
            { label: 'Overview & Threat Model', to: '/agent-mesh/overview' },
            { label: 'Quickstart & Enrollment', to: '/agent-mesh/quickstart-and-enrollment' },
            { label: 'Existing Agents (AGY, Cline, Codex)', to: '/agent-mesh/integrating-existing-agents' },
            { label: 'MCP & A2A Proxy Guide', to: '/agent-mesh/proxy-mcp-and-a2a' },
            { label: 'SDK Integration (All 5 Languages)', to: '/agent-mesh/sdks/overview' },
          ],
        },
        {
          title: 'Examples',
          items: [
            { label: 'All Industry Blueprints', to: '/examples/overview' },
            { label: '4-Level Hierarchical Org', to: '/examples/hierarchical-org-example' },
            { label: 'Banking & FinTech (SoD)', to: '/examples/fintech-wire-transfer-sod' },
            { label: 'Healthcare EHR & Break-Glass', to: '/examples/healthcare-ehr-breakglass' },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} Sentinel Access Control (v2).`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['csharp', 'python', 'typescript', 'bash', 'json', 'yaml', 'sql', 'docker'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
