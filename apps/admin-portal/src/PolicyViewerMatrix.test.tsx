import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "./App";

vi.mock("@monaco-editor/react", () => ({
  Editor: ({ value, theme }: { value?: string; theme?: string }) => (
    <pre data-testid="monaco-editor" data-theme={theme}>{value}</pre>
  ),
  DiffEditor: ({ original, modified, theme }: { original?: string; modified?: string; theme?: string }) => (
    <div data-testid="monaco-diff-editor" data-theme={theme}>
      <pre data-testid="diff-original">{original}</pre>
      <pre data-testid="diff-modified">{modified}</pre>
    </div>
  )
}));

const SCHEMA_V2 = `namespace Billing {
  entity Role;
  entity User in [Role];
  entity Invoice;
  action "View", "Refund" appliesTo {
    principal: [User],
    resource: [Invoice]
  };
}`;

const POLICIES_V1 = `@id("viewer-only")
permit (
  principal in Billing::Role::"Viewer",
  action == Billing::Action::"View",
  resource
);`;

const POLICIES_V2 = `@id("viewer-only")
permit (
  principal in Billing::Role::"Viewer",
  action == Billing::Action::"View",
  resource
);

@id("refund-admin")
permit (
  principal in Billing::Role::"Admin",
  action == Billing::Action::"Refund",
  resource is Billing::Invoice
);`;

function createMatrixFetch() {
  const calls: Array<{ url: string; method: string; body?: any }> = [];

  const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ url, method, body });

    const json = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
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
    if (url.endsWith("/api/v1/admin/apps") && method === "POST") {
      return json({ appId: body.appId, namespace: body.namespace, displayName: body.displayName }, 201);
    }
    if (url.includes("/api/v1/admin/apps")) {
      return json([
        {
          appId: "app_billing",
          namespace: "Billing",
          displayName: "Billing Platform",
          description: "Payments & refunds",
          engineType: "Cedar",
          activeVersion: 2,
          latestVersion: 2,
          totalVersions: 2,
          isRolledBack: false,
          metrics24h: { totalChecks: 500, allowCount: 490, denyCount: 10 }
        }
      ]);
    }
    if (url.endsWith("/policies")) {
      return json([
        {
          policyId: "default",
          isDefault: true,
          activeVersion: 2,
          latestVersion: 2,
          totalVersions: 2,
          assignedTenantCount: 1
        }
      ]);
    }
    if (url.includes("/versions/1/activate") && method === "POST") {
      return json({ activeVersion: 1 });
    }
    if (url.includes("/bundles") && method === "POST") {
      return json({ version: 3 });
    }
    if (url.includes("/versions/1")) {
      return json({
        version: 1,
        isActive: false,
        isLatest: false,
        schema: SCHEMA_V2,
        policies: POLICIES_V1,
        changeNotes: "Initial v1",
        checksumSha256: "aaaa1111bbbb2222",
        createdBy: "admin-1"
      });
    }
    if (url.includes("/versions/2")) {
      return json({
        version: 2,
        isActive: true,
        isLatest: true,
        schema: SCHEMA_V2,
        policies: POLICIES_V2,
        changeNotes: "Added refund-admin",
        checksumSha256: "cccc3333dddd4444",
        createdBy: "admin-1"
      });
    }
    if (url.includes("/versions")) {
      return json([
        { version: 2, isActive: true, isLatest: true, changeNotes: "Added refund-admin", checksumSha256: "cccc3333dddd4444", createdBy: "admin-1" },
        { version: 1, isActive: false, isLatest: false, changeNotes: "Initial v1", checksumSha256: "aaaa1111bbbb2222", createdBy: "admin-1" }
      ]);
    }
    if (url.includes("/activations")) {
      return json([]);
    }
    if (url.includes("/role-grants")) {
      return json([]);
    }
    if (url.includes("/temporary-roles") && method === "POST") {
      return json({ grantId: "jit-1", status: "Active" }, 201);
    }
    return json({});
  });

  return { mockFetch, calls };
}

function renderApp() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <App />
    </QueryClientProvider>
  );
}

describe("Policy Viewer Complete State Matrix & Core Modals", () => {
  let tracker: ReturnType<typeof createMatrixFetch>;

  beforeEach(() => {
    tracker = createMatrixFetch();
    vi.stubGlobal("fetch", tracker.mockFetch);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("exercises all 8 combinations of (Active/Historical) x (Policies/Schema) x (Code/Visual) including Historical+Diff+Schema+Visual", async () => {
    const user = userEvent.setup();
    renderApp();

    // 1. Active (v2) + Policies + Code -> Monaco Editor
    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toHaveTextContent("refund-admin");
    });

    // 2. Active (v2) + Policies + Visual -> PolicyVisualView (no Monaco)
    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-editor")).not.toBeInTheDocument();
      expect(screen.getByText(/Policy Cards \(2\)/i)).toBeInTheDocument();
    });

    // 3. Active (v2) + Schema + Visual -> SchemaGraphView (no Monaco)
    await user.click(screen.getByRole("button", { name: /Schema \(\.cedarschema\)/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-editor")).not.toBeInTheDocument();
      expect(screen.getByText("3 Entities")).toBeInTheDocument();
    });

    // 4. Active (v2) + Schema + Code -> Monaco Editor with schema
    await user.click(screen.getByRole("button", { name: /^Code$/i }));
    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toHaveTextContent("namespace Billing");
    });

    // Switch to Historical version (v1) — Diff vs Active is checked by default
    await user.click(screen.getByText("Initial v1"));

    // 5. Historical (v1) + Diff ON + Schema + Code -> Monaco DiffEditor
    await waitFor(() => {
      expect(screen.getByTestId("monaco-diff-editor")).toBeInTheDocument();
    });

    // 6. Historical (v1) + Diff ON + Schema + Visual -> MUST show SchemaGraphView (regression guard!)
    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-diff-editor")).not.toBeInTheDocument();
      expect(screen.queryByTestId("monaco-editor")).not.toBeInTheDocument();
      expect(screen.getByText("3 Entities")).toBeInTheDocument();
    });

    // 7. Historical (v1) + Diff ON + Policies + Visual -> PolicyVisualDiffView (no Monaco)
    await user.click(screen.getByRole("button", { name: /Policies \(\.cedar\)/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("monaco-diff-editor")).not.toBeInTheDocument();
      expect(screen.getByText(/Visual Rule Diff/i)).toBeInTheDocument();
    });

    // 8. Historical (v1) + Diff ON + Policies + Code -> Monaco DiffEditor
    await user.click(screen.getByRole("button", { name: /^Code$/i }));
    await waitFor(() => {
      expect(screen.getByTestId("monaco-diff-editor")).toBeInTheDocument();
    });
  });

  it("completes Publish Bundle, Activate/Rollback, Register Application, and JIT Role workflows", async () => {
    const user = userEvent.setup();
    renderApp();

    await waitFor(() => {
      expect(screen.getByText(/\+ Publish Next/i)).toBeInTheDocument();
    });

    // Publish modal
    await user.click(screen.getByText(/\+ Publish Next/i));
    await user.type(screen.getByPlaceholderText("Change notes..."), "Release v3");
    await user.click(screen.getByRole("button", { name: /Validate & Publish/i }));
    await waitFor(() => {
      expect(tracker.calls.some((c) => c.url.includes("/bundles") && c.method === "POST")).toBe(true);
    });

    // Rollback / Activate historical version modal
    await user.click(screen.getByText("Initial v1"));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Set v1 as Active/i })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: /Set v1 as Active/i }));
    await user.type(screen.getByPlaceholderText("Mandatory audit reason..."), "INC-9001 rollback");
    await user.click(screen.getByRole("button", { name: /Confirm Activate v1/i }));
    await waitFor(() => {
      expect(tracker.calls.some((c) => c.url.includes("/versions/1/activate") && c.method === "POST")).toBe(true);
    });

    // Register Application modal
    await user.click(screen.getByRole("button", { name: /Register application/i }));
    await user.type(screen.getByPlaceholderText(/app_logistics_01/i), "app_crm");
    await user.type(screen.getByPlaceholderText(/LogisticsApp/i), "CrmApp");
    await user.type(screen.getByPlaceholderText("Display Name"), "CRM Portal");
    await user.click(screen.getByRole("button", { name: /^Register$/i }));
    await waitFor(() => {
      expect(tracker.calls.some((c) => c.url.endsWith("/api/v1/admin/apps") && c.method === "POST")).toBe(true);
    });

    // Temporary JIT Role grant workflow
    await user.click(screen.getByRole("button", { name: /M2M & JIT Roles/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Grant Temporary Role/i })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: /Grant Temporary Role/i }));
    await waitFor(() => {
      expect(tracker.calls.some((c) => c.url.includes("/temporary-roles") && c.method === "POST")).toBe(true);
    });
  });
});
