import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "../App";

vi.mock("@monaco-editor/react", () => ({
  Editor: ({ value }: { value?: string }) => <pre data-testid="monaco-editor">{value}</pre>,
  DiffEditor: () => <div data-testid="monaco-diff-editor" />
}));

function mockFetchForTour() {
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
      return json({ initialized: true, orgName: "Acme Corp", oidcProviders: [] });
    }
    if (url.includes("/api/v1/auth/me")) {
      return json({
        userId: "admin-1",
        orgId: "org_acme",
        orgName: "Acme Corp",
        email: "admin@acme.com",
        displayName: "Acme Admin",
        role: "Admin",
        authProvider: "local",
        totpEnabled: true,
        mustChangePassword: false,
        assignedAppIds: [],
        assignedAccessPolicyIds: []
      });
    }
    if (url.includes("/api/v1/admin/apps")) {
      return json([
        {
          appId: "app_billing",
          namespace: "Billing",
          displayName: "Billing Platform",
          description: "Payments",
          engineType: "Cedar",
          activeVersion: 1,
          latestVersion: 1,
          totalVersions: 1,
          isRolledBack: false,
          metrics24h: { totalChecks: 10, allowCount: 10, denyCount: 0 }
        }
      ]);
    }
    if (url.endsWith("/policies")) {
      return json([
        {
          appId: "app_billing",
          policyId: "default",
          displayName: "Default",
          isDefault: true,
          isRolledBack: false,
          activeVersion: 1,
          latestVersion: 1,
          totalVersions: 1,
          assignedTenantCount: 0,
          createdAtUtc: "2026-01-01T00:00:00Z",
          updatedAtUtc: "2026-01-01T00:00:00Z"
        }
      ]);
    }
    if (url.includes("/versions/1")) {
      return json({
        version: 1,
        isActive: true,
        isLatest: true,
        schema: 'namespace Billing { entity User; entity Invoice; action "View" appliesTo { principal: [User], resource: [Invoice] }; }',
        policies: "permit (principal, action, resource);",
        changeNotes: "v1",
        checksumSha256: "abc123456789",
        createdBy: "admin-1"
      });
    }
    if (url.includes("/versions")) {
      return json([
        { version: 1, isActive: true, isLatest: true, changeNotes: "v1", checksumSha256: "abc123456789", createdBy: "admin-1" }
      ]);
    }
    if (url.includes("/agent-mesh")) {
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
    if (url.includes("/tenants")) return json([]);
    if (url.includes("/api-keys")) return json([]);
    if (url.includes("/activations")) return json([]);
    return json({});
  });
}

function renderApp() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <App />
    </QueryClientProvider>
  );
}

describe("Contextual Spotlight Guided Tour", () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.stubGlobal("fetch", mockFetchForTour());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("launches on first landing, steps through Next/Back/Done, and auto-launches once per newly visited screen", async () => {
    const user = userEvent.setup();
    renderApp();

    // First landing opens Welcome + Policy Versions tour (5 steps total)
    await waitFor(() => {
      expect(screen.getByTestId("spotlight-tour-card")).toBeInTheDocument();
      expect(screen.getByText("Switch or Register Applications")).toBeInTheDocument();
    });

    // Next -> Step 2, then Back -> Step 1
    await user.click(screen.getByTestId("spotlight-next-btn"));
    expect(screen.getByText("Application & Organization Navigation")).toBeInTheDocument();
    await user.click(screen.getByTestId("spotlight-prev-btn"));
    expect(screen.getByText("Switch or Register Applications")).toBeInTheDocument();

    // Advance through all 5 steps to Done
    for (let i = 0; i < 5; i++) {
      await user.click(screen.getByTestId("spotlight-next-btn"));
    }

    await waitFor(() => {
      expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();
    });

    // Visiting a brand-new screen (Agent Mesh) automatically triggers its contextual spotlight
    await user.click(screen.getByRole("button", { name: /^Agent Mesh$/i }));
    await waitFor(() => {
      expect(screen.getByTestId("spotlight-tour-card")).toBeInTheDocument();
      expect(screen.getByText("Sentinel Agent Mesh Control Plane")).toBeInTheDocument();
    });

    // Complete Agent Mesh spotlight
    await user.click(screen.getByTestId("spotlight-next-btn"));
    await waitFor(() => {
      expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();
    });

    // Revisiting Policy Versions (already completed) does NOT reopen spotlight
    await user.click(screen.getByRole("button", { name: /^Policy Versions$/i }));
    expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();
  });

  it("permanently skips all future screen tours when clicking Skip tour, while allowing manual replay via Help button", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByTestId("spotlight-tour-card")).toBeInTheDocument();
    });

    // Click Skip tour at any spotlight
    await user.click(screen.getByTestId("spotlight-skip-btn"));
    await waitFor(() => {
      expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();
    });

    // Navigating to unvisited screens must NOT trigger spotlight anymore
    await user.click(screen.getByRole("button", { name: /^Tenants & Profiles$/i }));
    expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^API Keys$/i }));
    expect(screen.queryByTestId("spotlight-tour-card")).not.toBeInTheDocument();

    // Manual replay via TopBar Help (?) button reopens the spotlight for the current screen
    await user.click(screen.getByTestId("topbar-tour-replay"));
    await waitFor(() => {
      expect(screen.getByTestId("spotlight-tour-card")).toBeInTheDocument();
      expect(screen.getByText("Scoped Application API Keys")).toBeInTheDocument();
    });
  });
});
