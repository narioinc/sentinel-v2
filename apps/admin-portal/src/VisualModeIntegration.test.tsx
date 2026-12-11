import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "./App";

const mockRevealLineInCenter = vi.fn();
const mockSetPosition = vi.fn();
const mockFocus = vi.fn();

vi.mock("@monaco-editor/react", () => ({
  Editor: ({ value, onMount }: { value?: string; onMount?: (editor: any) => void }) => {
    React.useEffect(() => {
      onMount?.({
        revealLineInCenter: mockRevealLineInCenter,
        setPosition: mockSetPosition,
        focus: mockFocus
      });
    }, []);
    return <pre data-testid="monaco-editor">{value}</pre>;
  },
  DiffEditor: ({ original, modified }: { original?: string; modified?: string }) => (
    <div data-testid="monaco-diff-editor">
      <pre data-testid="diff-original">{original}</pre>
      <pre data-testid="diff-modified">{modified}</pre>
    </div>
  )
}));

const SCHEMA_V2 = `namespace BrandDamApp {
  entity Role;
  entity Folder in [Folder];
  entity User in [Role];
  entity Asset in [Folder] {
    owner: User,
    isArchived: Bool
  };
  action "View", "EditMetadata", "Delete" appliesTo {
    principal: [User],
    resource: [Asset, Folder]
  };
}`;

const POLICIES_V1 = `@id("v1-viewer-only")
permit (
  principal in BrandDamApp::Role::"Viewer",
  action == BrandDamApp::Action::"View",
  resource
);`;

const POLICIES_V2 = `@id("viewer-read")
permit (
  principal in BrandDamApp::Role::"Viewer",
  action == BrandDamApp::Action::"View",
  resource
);

@id("forbid-archived-delete")
forbid (
  principal,
  action == BrandDamApp::Action::"Delete",
  resource is BrandDamApp::Asset
)
when {
  resource.isArchived == true
};`;

function createMockFetch(options?: { withPendingApproval?: boolean; edition?: "oss" | "enterprise" }) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });

    if (url.includes("/api/v1/system/capabilities")) {
      const edition = options?.edition ?? "enterprise";
      return json({
        edition,
        licenseStatus: edition === "oss" ? "oss" : "evaluation",
        features:
          edition === "oss"
            ? []
            : ["saml-sso", "four-eyes-approval", "audit-replay", "audit-hash-chain", "scim-provisioning"]
      });
    }
    if (url.includes("/api/v1/auth/bootstrap-status")) {
      return json({
        needsBootstrap: false,
        orgDisplayName: "Acme Corp",
        oidcProviders: [],
        samlProviders: []
      });
    }
    if (url.includes("/api/v1/auth/me")) {
      return json({
        userId: "admin-1",
        orgId: "org_acme",
        email: "admin@acme.com",
        displayName: "Acme Admin",
        role: "Admin",
        authProvider: "local",
        mfaEnabled: false,
        assignedAppIds: ["app_brand_dam"]
      });
    }
    if (url.includes("/api/v1/admin/apps")) {
      return json([
        {
          appId: "app_brand_dam",
          namespace: "BrandDamApp",
          displayName: "Brand DAM",
          description: "Digital Asset Management",
          engineType: "Cedar",
          activeVersion: 2,
          latestVersion: 2,
          totalVersions: 2,
          isRolledBack: false,
          createdAtUtc: "2026-12-10T00:00:00Z",
          updatedAtUtc: "2026-12-11T00:00:00Z",
          metrics24h: { totalChecks: 42, allowedCount: 38, deniedCount: 4 }
        }
      ]);
    }
    if (url.endsWith("/api/v1/apps/app_brand_dam/policies")) {
      return json([
        {
          policyId: "default",
          displayName: "Default Policy",
          description: "Primary policy profile",
          isDefault: true,
          activeVersion: 2,
          latestVersion: 2,
          totalVersions: 2,
          assignedTenantCount: 1
        }
      ]);
    }
    if (url.endsWith("/api/v1/apps/app_brand_dam/policies/default/versions")) {
      return json([
        {
          version: 2,
          isActive: true,
          isLatest: true,
          changeNotes: "Added archived guardrail",
          checksumSha256: "2222222222222222",
          createdBy: "admin-1",
          createdAtUtc: "2026-12-11T00:00:00Z"
        },
        {
          version: 1,
          isActive: false,
          isLatest: false,
          changeNotes: "Initial viewer policy",
          checksumSha256: "1111111111111111",
          createdBy: "admin-1",
          createdAtUtc: "2026-12-10T00:00:00Z"
        }
      ]);
    }
    if (url.endsWith("/api/v1/apps/app_brand_dam/policies/default/versions/2")) {
      return json({
        version: 2,
        schema: SCHEMA_V2,
        policies: POLICIES_V2,
        checksumSha256: "2222222222222222",
        isActive: true
      });
    }
    if (url.endsWith("/api/v1/apps/app_brand_dam/policies/default/versions/1")) {
      return json({
        version: 1,
        schema: SCHEMA_V2,
        policies: POLICIES_V1,
        checksumSha256: "1111111111111111",
        isActive: false
      });
    }
    if (url.includes("/policy-bundles/activations")) {
      return json([]);
    }
    if (url.includes("/governance/settings")) {
      return json({
        appId: "app_brand_dam",
        requireFourEyesApproval: Boolean(options?.withPendingApproval)
      });
    }
    if (url.includes("/approval-requests")) {
      return json(
        options?.withPendingApproval
          ? [
              {
                approvalId: "apr_v1",
                appId: "app_brand_dam",
                policyId: "default",
                targetVersion: 1,
                status: "Pending",
                requestedBy: "other-admin",
                requestedAtUtc: "2026-12-11T00:00:00Z",
                reason: "Rollback to v1 for review"
              }
            ]
          : []
      );
    }
    if (url.includes("/governance/status") || url.includes("/change-requests")) {
      return json({ fourEyesEnabled: false, pendingRequests: [] });
    }
    return json([]);
  });
}

function renderAdminApp() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } }
  });
  return render(
    <QueryClientProvider client={qc}>
      <App />
    </QueryClientProvider>
  );
}

describe("Admin Portal Phase 1 Integration (Code | Visual Toggle)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("fetch", createMockFetch());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("toggles between Code, Visual Policy Cards, Access Matrix, Schema Graph, Jump-to-Code, and Historical Diff", async () => {
    const user = userEvent.setup();
    renderAdminApp();

    // 1. Wait for app & active v2 policies to load in Code mode by default
    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toHaveTextContent("forbid-archived-delete");
    });

    // 2. Switch to Visual mode -> Policy Cards rendered
    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    expect(screen.getByText("viewer-read")).toBeInTheDocument();
    expect(screen.getByText("forbid-archived-delete")).toBeInTheDocument();
    expect(screen.getByText("1 Permit")).toBeInTheDocument();
    expect(screen.getByText("1 Forbid")).toBeInTheDocument();

    // 3. Switch to Access Matrix inside Visual mode
    await user.click(screen.getByRole("button", { name: /Access Matrix/i }));
    expect(screen.getByText("Principal / Role")).toBeInTheDocument();
    expect(screen.getByText('in Role::"Viewer"')).toBeInTheDocument();

    // 4. Jump back to Code from a Policy Card and verify Monaco reveals the exact line
    await user.click(screen.getByRole("button", { name: /Policy Cards/i }));
    const viewInCodeButtons = screen.getAllByRole("button", { name: /View in Code/i });
    await user.click(viewInCodeButtons[1]); // forbid-archived-delete starts at line 8

    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toBeInTheDocument();
      expect(mockRevealLineInCenter).toHaveBeenCalledWith(8);
      expect(mockSetPosition).toHaveBeenCalledWith({ lineNumber: 8, column: 1 });
    });

    // 5. Switch to Schema (.cedarschema) + Visual -> Schema Graph rendered
    await user.click(screen.getByRole("button", { name: /Schema \(\.cedarschema\)/i }));
    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    expect(screen.getByText("4 Entities")).toBeInTheDocument();
    expect(screen.getByText("3 Actions")).toBeInTheDocument();
    expect(screen.getAllByText("BrandDamApp").length).toBeGreaterThanOrEqual(2);

    // Trace an action inside integrated Schema Graph
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.getByText('Action::"Delete"')).toBeInTheDocument();

    // 6. Select historical version v1 -> Visual Rule Diff vs Code Diff
    await user.click(screen.getByRole("button", { name: /Policies \(\.cedar\)/i }));
    await user.click(screen.getByRole("button", { name: /v1/i }));

    // Enable Diff vs Active while in Visual mode -> renders Visual Rule Diff (v2 -> v1)
    const diffCheckbox = screen.getByRole("checkbox");
    await user.click(diffCheckbox);
    await waitFor(() => {
      expect(screen.getByText(/Visual Rule Diff: v2 \(Active\) → v1/i)).toBeInTheDocument();
      expect(screen.getByText(/High-Risk Policy Change Detected/i)).toBeInTheDocument();
    });

    // Switching to Code with diffMode checked renders Monaco DiffEditor
    await user.click(screen.getByRole("button", { name: /^Code$/i }));
    await waitFor(() => {
      expect(screen.getByTestId("monaco-diff-editor")).toBeInTheDocument();
    });

    // Unchecking Diff + switching to Visual shows v1's policy card directly
    await user.click(diffCheckbox);
    await user.click(screen.getByRole("button", { name: /^Visual$/i }));
    await waitFor(() => {
      expect(screen.getByText("v1-viewer-only")).toBeInTheDocument();
    });
  });

  it("opens Visual Rule Diff directly when clicking Review Diff on a pending 4-Eyes approval", async () => {
    vi.stubGlobal("fetch", createMockFetch({ withPendingApproval: true }));
    const user = userEvent.setup();
    renderAdminApp();

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Review Diff/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Review Diff/i }));

    await waitFor(() => {
      expect(screen.getByText(/Visual Rule Diff: v2 \(Active\) → v1/i)).toBeInTheDocument();
      expect(screen.getByText(/High-Risk Policy Change Detected/i)).toBeInTheDocument();
      expect(screen.getAllByText("forbid-archived-delete").length).toBeGreaterThanOrEqual(1);
    });
  });

  it("hides Enterprise 4-Eyes governance bar when connected to Sentinel OSS edition", async () => {
    vi.stubGlobal("fetch", createMockFetch({ edition: "oss", withPendingApproval: true }));
    renderAdminApp();

    await waitFor(() => {
      expect(screen.getByTestId("monaco-editor")).toBeInTheDocument();
    });

    expect(screen.queryByText(/4-Eyes Policy Approval/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Review Diff/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Enterprise Suite/i })).not.toBeInTheDocument();
  });
});
