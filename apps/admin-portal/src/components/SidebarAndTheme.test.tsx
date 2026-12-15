import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";

const mockEditorThemes: string[] = [];

vi.mock("@monaco-editor/react", () => ({
  Editor: ({ value, theme }: { value?: string; theme?: string }) => {
    mockEditorThemes.push(theme ?? "default");
    return <pre data-testid="monaco-editor" data-theme={theme}>{value}</pre>;
  },
  DiffEditor: ({ original, modified, theme }: { original?: string; modified?: string; theme?: string }) => (
    <div data-testid="monaco-diff-editor" data-theme={theme}>
      <pre>{original}</pre>
      <pre>{modified}</pre>
    </div>
  )
}));

function mockFetchForShell() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });

    if (url.includes("/api/v1/system/capabilities")) {
      return json({ edition: "oss", licenseStatus: "oss", features: [] });
    }
    if (url.includes("/api/v1/auth/bootstrap-status")) {
      return json({ needsBootstrap: false, orgDisplayName: "Acme Corp", oidcProviders: [], samlProviders: [] });
    }
    if (url.includes("/api/v1/auth/me")) {
      return json({
        userId: "admin-1",
        orgId: "org_acme",
        orgName: "Acme Corp",
        email: "admin@acme.com",
        displayName: "Acme Admin",
        role: "Admin",
        totpEnabled: true
      });
    }
    if (url.includes("/api/v1/admin/apps")) {
      return json([
        {
          appId: "app_billing",
          namespace: "Billing",
          displayName: "Billing Platform",
          description: "Payments & refunds",
          engineType: "Cedar",
          activeVersion: 4,
          latestVersion: 4,
          totalVersions: 4,
          isRolledBack: false,
          metrics24h: { totalChecks: 1200, allowCount: 1180, denyCount: 20 }
        },
        {
          appId: "app_orders",
          namespace: "Orders",
          displayName: "Orders Service",
          description: "Order management",
          engineType: "Cedar",
          activeVersion: 2,
          latestVersion: 2,
          totalVersions: 2,
          isRolledBack: false,
          metrics24h: { totalChecks: 450, allowCount: 440, denyCount: 10 }
        }
      ]);
    }
    if (url.includes("/policies") && url.endsWith("/policies")) {
      return json([
        {
          policyId: "default",
          isDefault: true,
          activeVersion: 4,
          latestVersion: 4,
          totalVersions: 1,
          assignedTenantCount: 2
        }
      ]);
    }
    if (url.includes("/versions/")) {
      return json({
        version: 4,
        isActive: true,
        isLatest: true,
        schema: 'namespace Billing { entity User; entity Invoice; action "View" appliesTo { principal: [User], resource: [Invoice] }; }',
        policies: 'permit (principal, action, resource);',
        changeNotes: "Initial",
        checksumSha256: "abcdef1234567890",
        createdBy: "admin-1"
      });
    }
    if (url.includes("/versions")) {
      return json([
        {
          version: 4,
          isActive: true,
          isLatest: true,
          changeNotes: "Initial",
          checksumSha256: "abcdef1234567890",
          createdBy: "admin-1"
        }
      ]);
    }
    if (url.includes("/activations")) {
      return json([]);
    }
    if (url.includes("/agent-mesh/state")) {
      return json({
        appId: "app_billing",
        groups: [],
        agents: [],
        interfaces: [],
        rules: [],
        guardrails: {
          blockCrossTenant: true,
          requireHumanOriginForDestructive: true,
          maxDelegationDepth: 3,
          forbidSelfElevation: true,
          blockExpiredDelegation: true,
          forbidUntrustedExternalMutations: true
        }
      });
    }
    return json({});
  });
}

function renderApp() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } }
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  );
}

describe("Left Sidebar Layout & Light/Dark Theme", () => {
  beforeEach(() => {
    mockEditorThemes.length = 0;
    window.localStorage.clear();
    document.documentElement.classList.remove("dark");
    vi.stubGlobal("fetch", mockFetchForShell());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders left sidebar navigation, app switcher, and breadcrumb header", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByTestId("sentinel-sidebar")).toBeInTheDocument();
      expect(screen.getByTestId("app-switcher-trigger")).toHaveTextContent("Billing Platform");
    });

    // Switch app via dropdown
    await user.click(screen.getByTestId("app-switcher-trigger"));
    expect(screen.getByTestId("app-switcher-menu")).toBeInTheDocument();
    await user.click(screen.getByText("Orders Service"));

    await waitFor(() => {
      expect(screen.getByTestId("app-switcher-trigger")).toHaveTextContent("Orders Service");
    });
  });

  it("collapses and expands the left sidebar", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByTestId("sentinel-sidebar")).toHaveClass("w-64");
    });

    await user.click(screen.getByTestId("sidebar-collapse-toggle"));
    expect(screen.getByTestId("sentinel-sidebar")).toHaveClass("w-[68px]");

    await user.click(screen.getByTestId("sidebar-collapse-toggle"));
    expect(screen.getByTestId("sentinel-sidebar")).toHaveClass("w-64");
  });

  it("toggles between light and dark themes via single topbar button and syncs html.dark, localStorage, and Monaco", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toHaveAttribute("data-theme", "vs");
    });
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    // Ensure no redundant sidebar theme toggle exists
    expect(screen.queryByTestId("theme-toggle-button")).not.toBeInTheDocument();

    // Toggle to dark via topbar button
    await user.click(screen.getByTestId("topbar-theme-toggle"));
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(window.localStorage.getItem("sentinel_ui_theme")).toBe("dark");
    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toHaveAttribute("data-theme", "vs-dark");
    });

    // Toggle back to light via topbar button
    await user.click(screen.getByTestId("topbar-theme-toggle"));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(window.localStorage.getItem("sentinel_ui_theme")).toBe("light");
  });

  it("switches cleanly from Code editor to Visual view for both Policies and Schema", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-editor")).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Schema \(\.cedarschema\)/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-editor")).not.toBeInTheDocument();
      expect(screen.queryByTestId("monaco-diff-editor")).not.toBeInTheDocument();
    });
  });
});
