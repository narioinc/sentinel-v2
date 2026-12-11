import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { FourEyesGovernanceBar } from "./FourEyesGovernanceBar";

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("FourEyesGovernanceBar", () => {
  it("renders pending approvals, enforces separation of duties, and triggers onInspectDiff + approve/reject", async () => {
    const user = userEvent.setup();
    const onInspectDiff = vi.fn();
    const onApproved = vi.fn();
    const apiFetch = vi.fn(async (path: string, init?: RequestInit): Promise<any> => {
      if (path.endsWith("/governance/settings") && !init?.method) {
        return { appId: "app_dam", requireFourEyesApproval: true };
      }
      if (path.endsWith("/approval-requests")) {
        return [
          {
            approvalId: "apr_1",
            appId: "app_dam",
            policyId: "default",
            targetVersion: 3,
            status: "Pending",
            requestedBy: "alice",
            requestedAtUtc: "2026-12-11T00:00:00Z",
            reason: "Promote v3 with stricter guardrail",
            replayImpact: {
              totalEvaluated: 100,
              unchangedCount: 95,
              allowToDenyCount: 4,
              denyToAllowCount: 1
            }
          },
          {
            approvalId: "apr_2",
            appId: "app_dam",
            policyId: "eu-strict",
            targetVersion: 2,
            status: "Pending",
            requestedBy: "bob",
            requestedAtUtc: "2026-12-11T01:00:00Z",
            reason: "EU GDPR update"
          }
        ];
      }
      return {};
    });

    renderWithQuery(
      <FourEyesGovernanceBar
        appId="app_dam"
        policyId="default"
        selectedVersion={3}
        currentUser="alice"
        isAdmin={true}
        apiFetch={apiFetch}
        onApproved={onApproved}
        onInspectDiff={onInspectDiff}
      />
    );

    await waitFor(() => {
      expect(screen.getByText(/Pending Approvals \(2\)/i)).toBeInTheDocument();
    });

    // Replay impact shown
    expect(screen.getByText(/4 Allow→Deny, 1 Deny→Allow/)).toBeInTheDocument();

    // Self-approval prevented for alice's own request (apr_1), allowed for bob's (apr_2)
    const approveButtons = screen.getAllByRole("button", { name: /^Approve$/i });
    expect(approveButtons[0]).toBeDisabled();
    expect(approveButtons[1]).not.toBeDisabled();

    // Click Review Diff on first pending request
    const reviewDiffButtons = screen.getAllByRole("button", { name: /Review Diff/i });
    await user.click(reviewDiffButtons[0]);
    expect(onInspectDiff).toHaveBeenCalledWith("default", 3);

    // Click Review Diff on second pending request
    await user.click(reviewDiffButtons[1]);
    expect(onInspectDiff).toHaveBeenCalledWith("eu-strict", 2);

    // Approve bob's request -> calls POST /approve and triggers onApproved
    await user.click(approveButtons[1]);
    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_dam/approval-requests/apr_2/approve",
        expect.objectContaining({ method: "POST" })
      );
      expect(onApproved).toHaveBeenCalledTimes(1);
    });
  });

  it("allows admin to toggle 4-Eyes governance ON when disabled", async () => {
    const user = userEvent.setup();
    const apiFetch = vi.fn(async (path: string, init?: RequestInit): Promise<any> => {
      if (path.endsWith("/governance/settings") && !init?.method) {
        return { appId: "app_dam", requireFourEyesApproval: false };
      }
      if (path.endsWith("/approval-requests")) {
        return [];
      }
      return { appId: "app_dam", requireFourEyesApproval: true };
    });

    renderWithQuery(
      <FourEyesGovernanceBar
        appId="app_dam"
        policyId="default"
        selectedVersion={2}
        currentUser="alice"
        isAdmin={true}
        apiFetch={apiFetch}
      />
    );

    await waitFor(() => {
      expect(screen.getByText(/4-Eyes Policy Approval \(Optional — Off\)/i)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Enable 4-Eyes/i }));
    await waitFor(() => {
      expect(apiFetch).toHaveBeenCalledWith(
        "/api/v1/apps/app_dam/governance/settings",
        expect.objectContaining({
          method: "PUT",
          body: JSON.stringify({ requireFourEyesApproval: true })
        })
      );
    });
  });
});
