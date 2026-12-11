import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyPlaygroundApp } from "./App";

vi.mock("@monaco-editor/react", () => ({
  default: ({ value }: { value?: string }) => <pre data-testid="monaco-editor">{value}</pre>
}));

vi.mock("@xyflow/react", () => ({
  ReactFlow: ({ nodes }: { nodes?: any[] }) => (
    <div data-testid="react-flow-tree">nodes={nodes?.length ?? 0}</div>
  ),
  Background: () => null,
  Controls: () => null,
  Position: { Top: "top", Bottom: "bottom" }
}));

describe("Policy Playground Integration (Decision Tree | Rule Match Overlay)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("evaluates a request, toggles between Decision Tree and Rule Match Overlay, and highlights blocking forbid + overridden permit", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input.toString();
        const json = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { "Content-Type": "application/json" }
          });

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
            userId: "dev-1",
            email: "dev@acme.com",
            displayName: "Dev User",
            role: "Developer",
            mfaEnabled: false
          });
        }
        if (url.includes("/api/v1/playground/evaluate")) {
          return json({
            allowed: false,
            decision: "Deny",
            resolutionOutcome: "ExplicitForbid",
            summary: "Request denied by legal-hold-forbid",
            determiningPolicies: ["legal-hold-forbid"],
            compilerWarningsOrErrors: [],
            evaluationDurationMs: 3,
            decisionTree: {
              nodeId: "root",
              nodeType: "Decision",
              label: "Deny",
              evaluatedResult: false,
              isOnCausalPath: true,
              children: [
                {
                  nodeId: "p1",
                  nodeType: "Policy",
                  label: "editor-dept-edit",
                  policyId: "editor-dept-edit",
                  effect: "Permit",
                  evaluatedResult: true,
                  isOnCausalPath: false
                },
                {
                  nodeId: "p2",
                  nodeType: "Policy",
                  label: "legal-hold-forbid",
                  policyId: "legal-hold-forbid",
                  effect: "Forbid",
                  evaluatedResult: true,
                  isOnCausalPath: true,
                  detail: "resource.legalHold == true"
                }
              ]
            }
          });
        }
        return json({});
      })
    );

    const { container } = render(<PolicyPlaygroundApp />);

    // Wait for authenticated playground to load
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Evaluate & Render Decision Tree/i })).toBeInTheDocument();
    });

    // Click Evaluate
    await user.click(screen.getByRole("button", { name: /Evaluate & Render Decision Tree/i }));

    // Decision Tree is shown by default with DENIED badge
    await waitFor(() => {
      expect(screen.getByTestId("react-flow-tree")).toBeInTheDocument();
      expect(screen.getByText(/DENIED · ExplicitForbid/i)).toBeInTheDocument();
    });

    // Switch to Rule Match overlay
    await user.click(screen.getByRole("button", { name: /Rule Match/i }));

    expect(screen.getByText(/REQUEST DENIED · ExplicitForbid/i)).toBeInTheDocument();
    expect(screen.getByText("1 Blocking Forbid")).toBeInTheDocument();
    expect(screen.getByText("1 Overridden Permit")).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="blocking-forbid"]')).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="overridden-permit"]')).toBeInTheDocument();

    // Switch back to Decision Tree
    await user.click(screen.getByRole("button", { name: /^Decision Tree$/i }));
    expect(screen.getByTestId("react-flow-tree")).toBeInTheDocument();
  });
});
