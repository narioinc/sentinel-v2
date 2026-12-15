import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TenantsAndPoliciesTab } from "./TenantsAndPoliciesTab";
import { AppApiKeysTab } from "./AppApiKeysTab";
import { OrganizationView } from "./OrganizationView";
import { OrgAuditTrailView } from "./OrgAuditTrailView";
import { AuthGate } from "./AuthGate";
import { UserSecurityModal } from "./UserSecurityModal";

vi.mock("qrcode", () => ({
  default: {
    toDataURL: vi.fn(async () => "data:image/png;base64,MOCKQR")
  }
}));

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

const SAMPLE_APPS = [
  {
    appId: "app_billing",
    namespace: "Billing",
    displayName: "Billing Platform",
    description: "Payments",
    engineType: "Cedar",
    activeVersion: 2,
    latestVersion: 2,
    totalVersions: 2,
    isRolledBack: false,
    metrics24h: { totalChecks: 100, allowCount: 95, denyCount: 5 }
  }
];

describe("Comprehensive Workflows for All 6 Admin Views", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("TenantsAndPoliciesTab: lists profiles/tenants, creates policy profile, and registers tenant", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith("/policies") && init?.method === "POST") return { policyId: "hipaa-strict" };
      if (path.endsWith("/tenants") && init?.method === "POST") return { tenantId: "tenant_acme" };
      if (path.endsWith("/policies")) {
        return [
          {
            appId: "app_billing",
            policyId: "default",
            displayName: "Default",
            isDefault: true,
            isRolledBack: false,
            activeVersion: 2,
            latestVersion: 2,
            totalVersions: 2,
            assignedTenantCount: 1,
            createdAtUtc: "2026-01-01T00:00:00Z",
            updatedAtUtc: "2026-01-01T00:00:00Z"
          }
        ];
      }
      if (path.endsWith("/tenants")) {
        return [
          {
            appId: "app_billing",
            tenantId: "tenant_eu",
            displayName: "EU Corp",
            assignedPolicyId: "default",
            effectivePolicyVersion: 2,
            status: "Active",
            createdAtUtc: "2026-01-01T00:00:00Z",
            updatedAtUtc: "2026-01-01T00:00:00Z"
          }
        ];
      }
      return [];
    });

    wrap(<TenantsAndPoliciesTab appId="app_billing" apiFetch={apiFetch as any} />);

    await waitFor(() => {
      expect(screen.getByText("EU Corp")).toBeInTheDocument();
    });

    const policyIdInput = screen.getByPlaceholderText(/policyId/i);
    await user.type(policyIdInput, "hipaa-strict");
    await user.click(screen.getByRole("button", { name: /Add Policy Profile/i }));

    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_billing/policies",
        expect.objectContaining({ method: "POST" })
      );
    });

    const tenantIdInput = screen.getByPlaceholderText(/tenant_contoso/i);
    await user.type(tenantIdInput, "tenant_acme");
    await user.click(screen.getByRole("button", { name: /^Add$/i }));

    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_billing/tenants",
        expect.objectContaining({ method: "POST" })
      );
    });
  });

  it("AppApiKeysTab: lists keys, generates a new API key with one-time secret, and revokes a key", async () => {
    const user = userEvent.setup();
    vi.stubGlobal("confirm", vi.fn(() => true));

    const apiFetch = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.endsWith("/api-keys") && init?.method === "POST") {
        return {
          plainTextKey: "sk_live_abc_SUPERSECRET_123",
          oneTimeNotice: "Copy now",
          metadata: {
            keyId: "key_new_1",
            appId: "app_billing",
            name: "CI Pipeline Key",
            keyPrefix: "sk_live_abc",
            scope: "AuthorizeOnly",
            status: "Active",
            storageProvider: "Database",
            createdBy: "admin-1",
            createdAtUtc: "2026-01-01T00:00:00Z",
            expiresAtUtc: "2026-02-01T00:00:00Z",
            policy: { statements: [{ effect: "Allow", resources: ["authorize"], actions: ["check"] }] }
          }
        };
      }
      if (path.includes("/api-keys/key_existing") && init?.method === "DELETE") {
        return undefined;
      }
      if (path.endsWith("/api-keys")) {
        return [
          {
            keyId: "key_existing",
            appId: "app_billing",
            name: "Existing Service Key",
            keyPrefix: "sk_live_old",
            scope: "AuthorizeOnly",
            status: "Active",
            storageProvider: "Database",
            createdBy: "admin-1",
            createdAtUtc: "2026-01-01T00:00:00Z",
            expiresAtUtc: "2027-01-01T00:00:00Z",
            policy: { statements: [{ effect: "Allow", resources: ["authorize"], actions: ["check"] }] }
          }
        ];
      }
      return [];
    });

    wrap(<AppApiKeysTab appId="app_billing" apiFetch={apiFetch as any} />);

    await waitFor(() => {
      expect(screen.getByText("Existing Service Key")).toBeInTheDocument();
    });

    const nameInput = screen.getByPlaceholderText(/prod-orders-sdk/i);
    await user.type(nameInput, "CI Pipeline Key");
    const submitBtn = screen.getAllByRole("button").find((b) => /Generate.*Key|Issue.*Key|Create.*Key/i.test(b.textContent ?? ""))!;
    await user.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByText(/API Key Created: CI Pipeline Key/i)).toBeInTheDocument();
      expect(screen.getAllByText(/sk_live_abc_SUPERSECRET_123/).length).toBeGreaterThanOrEqual(1);
    });

    const revokeBtn = screen.getAllByRole("button").find((b) => /Revoke/i.test(b.textContent ?? b.getAttribute("title") ?? ""))!;
    await user.click(revokeBtn);

    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_billing/api-keys/key_existing",
        expect.objectContaining({ method: "DELETE" })
      );
    });
  });

  it("OrganizationView: switches across Users, Access Policies, and OIDC/SSO tabs", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async (path: string) => {
      if (path === "/api/v1/org/users") {
        return [
          {
            userId: "alice",
            orgId: "org_acme",
            email: "alice@acme.com",
            displayName: "Alice Admin",
            role: "Admin",
            status: "Active",
            authProvider: "local",
            totpEnabled: true,
            assignedAppIds: ["app_billing"],
            assignedAccessPolicyIds: ["default-policy-admin"],
            createdBy: "system",
            createdAtUtc: "2026-01-01T00:00:00Z"
          }
        ];
      }
      if (path === "/api/v1/org/access-policies") {
        return [
          {
            accessPolicyId: "default-policy-developer",
            orgId: "org_acme",
            displayName: "Developer Policy",
            description: "Standard dev permissions",
            isSystemDefault: true,
            assignedDeveloperCount: 1,
            createdBy: "system",
            createdAtUtc: "2026-01-01T00:00:00Z",
            updatedAtUtc: "2026-01-01T00:00:00Z",
            policy: {
              statements: [{ effect: "Allow", resources: ["policies"], actions: ["read"] }]
            }
          }
        ];
      }
      if (path === "/api/v1/org/oidc-providers") {
        return [
          {
            providerId: "okta-prod",
            orgId: "org_acme",
            displayName: "Okta Production",
            providerType: "Okta",
            issuerUrl: "https://acme.okta.com",
            clientId: "cid_123",
            hasClientSecret: true,
            scopes: "openid profile email",
            enabled: true,
            autoProvisionUsers: true,
            defaultAppIds: [],
            defaultAccessPolicyIds: [],
            createdAtUtc: "2026-01-01T00:00:00Z",
            updatedAtUtc: "2026-01-01T00:00:00Z"
          }
        ];
      }
      return [];
    });

    wrap(<OrganizationView apps={SAMPLE_APPS as any} apiFetch={apiFetch as any} />);

    await waitFor(() => {
      expect(screen.getByText("Alice Admin")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Access Policies/i }));
    await waitFor(() => {
      expect(screen.getByText("Developer Policy")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /OIDC|SSO|Identity/i }));
    await waitFor(() => {
      expect(screen.getByText("Okta Production")).toBeInTheDocument();
    });
  });

  it("OrgAuditTrailView: displays KPIs and events and updates query when filtering", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async () => ({
      summary: {
        totalEvents: 42,
        policyChangeCount: 5,
        policyEvaluationCount: 30,
        allowCount: 25,
        denyCount: 5,
        roleGrantCount: 7,
        securityEventCount: 0,
        avgEvaluationDurationMs: 1.42
      },
      events: [
        {
          eventId: "evt_1",
          timestampUtc: "2026-01-01T12:00:00Z",
          appId: "app_billing",
          category: "PolicyChange",
          action: "PublishBundle",
          actor: "admin-1",
          outcome: "Success",
          summary: "Published v2 policy bundle",
          determiningPolicies: []
        }
      ]
    }));

    wrap(<OrgAuditTrailView orgName="Acme Corp" apps={SAMPLE_APPS as any} apiFetch={apiFetch as any} />);

    await waitFor(() => {
      expect(screen.getByText("Acme Corp Audit Trail")).toBeInTheDocument();
      expect(screen.getByText("Published v2 policy bundle")).toBeInTheDocument();
    });

    const searchInput = screen.getByPlaceholderText(/Search/i);
    await user.type(searchInput, "PublishBundle");

    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(expect.stringContaining("search=PublishBundle"));
    });
  });

  it("AuthGate: shows validation error on failed login and authenticates on valid login", async () => {
    const user = userEvent.setup();
    const onAuthenticated = vi.fn();

    let attempt = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        attempt++;
        if (attempt === 1) {
          return new Response(JSON.stringify({ detail: "Invalid credentials" }), {
            status: 401,
            headers: { "Content-Type": "application/json" }
          });
        }
        return new Response(
          JSON.stringify({
            authenticated: true,
            mfaRequired: false,
            user: {
              userId: "sentinelmock",
              orgId: "org_1",
              orgName: "Acme Corp",
              email: "mock@acme.com",
              displayName: "Sentinel Admin",
              role: "Admin",
              authProvider: "local",
              totpEnabled: true,
              mustChangePassword: false,
              assignedAppIds: [],
              assignedAccessPolicyIds: []
            }
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      })
    );

    render(
      <AuthGate
        status={{ initialized: true, orgId: "org_1", orgName: "Acme Corp", oidcProviders: [], samlProviders: [] }}
        apiBase=""
        appTitle="Sentinel Admin Portal"
        onAuthenticated={onAuthenticated}
      />
    );

    const userInput = screen.getByPlaceholderText(/you@company\.com or userid/i);
    await user.type(userInput, "sentinelmock");
    const pwInput = document.querySelector('input[type="password"]') as HTMLInputElement;
    await user.type(pwInput, "wrongpass");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(screen.getByText(/Invalid credentials/i)).toBeInTheDocument();
    });

    await user.clear(pwInput);
    await user.type(pwInput, "password");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(onAuthenticated).toHaveBeenCalledTimes(1);
    });
  });

  it("UserSecurityModal: initiates 2FA enrollment and displays formatted setup secret", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async (path: string) => {
      if (path === "/api/v1/auth/2fa/enroll") {
        return {
          manualEntryKey: "JBSWY3DPEHPK3PXP",
          formattedManualKey: "JBSW Y3DP EHPK 3PXP",
          otpAuthUri: "otpauth://totp/Sentinel:admin?secret=JBSWY3DPEHPK3PXP",
          issuer: "Sentinel",
          accountLabel: "admin@acme.com"
        };
      }
      return {};
    });

    render(
      <UserSecurityModal
        user={{
          userId: "admin-1",
          orgId: "org_1",
          orgName: "Acme Corp",
          email: "admin@acme.com",
          displayName: "Acme Admin",
          role: "Admin",
          authProvider: "local",
          totpEnabled: false,
          mustChangePassword: false,
          assignedAppIds: [],
          assignedAccessPolicyIds: []
        }}
        apiFetch={apiFetch as any}
        onClose={vi.fn()}
        onUserUpdated={vi.fn()}
      />
    );

    const enrollBtn = screen.getByRole("button", { name: /Set Up Authenticator App/i });
    await user.click(enrollBtn);

    await waitFor(() => {
      expect(screen.getByText(/JBSW Y3DP EHPK 3PXP/)).toBeInTheDocument();
    });
  });
});
