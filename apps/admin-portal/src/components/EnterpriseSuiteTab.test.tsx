import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { EnterpriseSuiteTab } from "./EnterpriseSuiteTab";

const ALL_EE_FEATURES = [
  "jit-break-glass",
  "policy-test-suites",
  "access-reviews",
  "blast-radius-analytics",
  "gitops-signed-bundles",
  "env-promotion-pipelines",
  "siem-webhooks"
];

function renderSuite(apiFetch: any) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <EnterpriseSuiteTab
        appId="app_brand_dam"
        policyId="default"
        activeVersion={2}
        currentUser="admin-1"
        isAdmin={true}
        enabledFeatures={ALL_EE_FEATURES}
        apiFetch={apiFetch}
      />
    </QueryClientProvider>
  );
}

describe("EnterpriseSuiteTab", () => {
  it("exercises all 6 Enterprise sub-tabs (Break-Glass, Policy Tests, Access Reviews, Blast Radius, GitOps/Promotions, SIEM Webhooks)", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async (path: string, init?: RequestInit): Promise<any> => {
      if (path.endsWith("/enterprise/break-glass") && !init?.method) {
        return [
          {
            requestId: "bg_1",
            principalId: "bob",
            roleId: "Publisher",
            durationMinutes: 30,
            ticketId: "INC-9001",
            justification: "Hotfix",
            status: "Pending",
            requestedBy: "dev-bob"
          }
        ];
      }
      if (path.endsWith("/enterprise/policies/default/test-suite")) {
        return { appId: "app_brand_dam", policyId: "default", blockActivationOnFailure: true, cases: [] };
      }
      if (path.endsWith("/run-tests")) {
        return {
          version: 2,
          allPassed: true,
          passedCount: 1,
          failedCount: 0,
          outcomes: [{ caseId: "c1", name: "Viewer can View", expectedAllowed: true, actualAllowed: true, passed: true }],
          staticFindings: []
        };
      }
      if (path.endsWith("/enterprise/access-reviews")) {
        return [
          {
            campaignId: "cmp_1",
            name: "Q4 Recertification",
            status: "Open",
            items: [
              {
                itemId: "rev_1",
                subjectDisplay: "User::alice",
                accessSummary: "Role 'Viewer'",
                status: "Pending"
              }
            ]
          }
        ];
      }
      if (path.includes("/analytics/least-privilege")) {
        return { totalActiveGrants: 3, unusedGrantsCount: 1, unusedGrants: [{ grantId: "g1", principalId: "old_user", roleId: "Editor", recommendation: "Consider revoking" }] };
      }
      if (path.includes("/analytics/blast-radius/")) {
        return { activeRoles: ["Viewer"], observedDecisionsCount: 10, observedAllows: 9, observedDenies: 1, unusedRoles: [] };
      }
      if (path.endsWith("/promotions/pipeline")) {
        return { stages: [{ environmentName: "dev" }, { environmentName: "staging" }, { environmentName: "prod" }] };
      }
      if (path.endsWith("/verify-signature")) {
        return { signatureValid: true, checksumMatchesCurrentBundle: true, message: "Signature valid" };
      }
      if (path.endsWith("/promotions/execute")) {
        return { succeeded: true, gateChecks: [{ gateName: "PolicyTestSuite", passed: true, detail: "OK" }] };
      }
      if (path.endsWith("/enterprise/webhooks")) {
        return [{ sinkId: "whk_1", name: "Splunk HEC", providerType: "SplunkHec", endpointUrl: "simulate://splunk" }];
      }
      if (path.endsWith("/enterprise/webhooks/deliveries")) {
        return [{ deliveryId: "dlv_1", status: "Simulated", eventType: "TestEvent", signatureSha256: "abcdef1234567890" }];
      }
      return {};
    });

    renderSuite(apiFetch);

    // 1. JIT Break-Glass tab (default)
    await waitFor(() => expect(screen.getByText(/INC-9001/)).toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: /^Approve$/i }));
    await waitFor(() =>
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_brand_dam/enterprise/break-glass/bg_1/approve",
        expect.objectContaining({ method: "POST" })
      )
    );

    // 2. Policy Tests & Guardrails
    await user.click(screen.getByRole("button", { name: /Policy Tests & Guardrails/i }));
    await user.click(screen.getByRole("button", { name: /Run Suite \(v2\)/i }));
    await waitFor(() => expect(screen.getByText(/1 Passed \/ 0 Failed/i)).toBeInTheDocument());

    // 3. Access Reviews
    await user.click(screen.getByRole("button", { name: /Access Reviews/i }));
    await waitFor(() => expect(screen.getByText(/Q4 Recertification/)).toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: /^Certify$/i }));
    await waitFor(() =>
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_brand_dam/enterprise/access-reviews/cmp_1/items/rev_1/decision",
        expect.objectContaining({ method: "POST" })
      )
    );

    // 4. Blast Radius
    await user.click(screen.getByRole("button", { name: /Blast Radius/i }));
    await user.click(screen.getByRole("button", { name: /^Analyze$/i }));
    await waitFor(() => expect(screen.getByText(/9 Allow \/ 1 Deny/)).toBeInTheDocument());

    // 5. GitOps & Promotions
    await user.click(screen.getByRole("button", { name: /GitOps & Promotions/i }));
    await user.click(screen.getByRole("button", { name: /Sign & Verify/i }));
    await waitFor(() => expect(screen.getByText(/VERIFIED/)).toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: /Promote v2/i }));
    await waitFor(() => expect(screen.getByText(/PROMOTION SUCCEEDED/)).toBeInTheDocument());

    // 6. SIEM Webhooks
    await user.click(screen.getByRole("button", { name: /SIEM Webhooks/i }));
    await waitFor(() => expect(screen.getAllByText(/Splunk HEC/).length).toBeGreaterThanOrEqual(2));
    await user.click(screen.getByRole("button", { name: /^Test$/i }));
    await waitFor(() =>
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_brand_dam/enterprise/webhooks/whk_1/test",
        expect.objectContaining({ method: "POST" })
      )
    );
  });
});
