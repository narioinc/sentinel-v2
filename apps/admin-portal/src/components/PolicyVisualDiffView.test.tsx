import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyVisualDiffView } from "./PolicyVisualDiffView";
import { parseCedarPolicies } from "../utils/cedarVisualParser";

describe("PolicyVisualDiffView", () => {
  const base = parseCedarPolicies(`
    @id("viewer-read")
    permit (principal in Role::"Viewer", action == Action::"View", resource);

    @id("editor-edit")
    permit (principal in Role::"Editor", action == Action::"Edit", resource);

    @id("forbid-delete")
    forbid (principal, action == Action::"Delete", resource);
  `);

  const target = parseCedarPolicies(`
    @id("viewer-read")
    permit (principal in Role::"Viewer", action == Action::"View", resource);

    @id("editor-edit")
    permit (principal in Role::"Editor", action in [Action::"Edit", Action::"Publish"], resource);

    @id("allow-all")
    permit (principal, action, resource);
  `);

  it("displays summary counts, high-risk governance warnings, and toggles unchanged rules", async () => {
    const user = userEvent.setup();
    render(
      <PolicyVisualDiffView
        baseVersion={1}
        targetVersion={2}
        basePolicies={base}
        targetPolicies={target}
      />
    );

    expect(screen.getByText(/Visual Rule Diff: v1 \(Active\) → v2/i)).toBeInTheDocument();
    expect(screen.getByText("+1 Added")).toBeInTheDocument();
    expect(screen.getByText("~1 Modified")).toBeInTheDocument();
    expect(screen.getByText("-1 Removed")).toBeInTheDocument();
    expect(screen.getByText("1 Unchanged")).toBeInTheDocument();

    // High-risk warnings for removed forbid + added wildcard permit
    expect(screen.getByText(/High-Risk Policy Change Detected/i)).toBeInTheDocument();
    expect(screen.getAllByText("forbid-delete").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("allow-all").length).toBeGreaterThanOrEqual(1);

    // Unchanged rule hidden by default
    expect(screen.queryByText("viewer-read")).not.toBeInTheDocument();

    // Toggle "Show unchanged rules"
    await user.click(screen.getByLabelText(/Show unchanged rules/i));
    expect(screen.getByText("viewer-read")).toBeInTheDocument();
  });

  it("renders empty diff state and no security warnings when versions are identical", () => {
    render(
      <PolicyVisualDiffView
        baseVersion={2}
        targetVersion={2}
        basePolicies={base}
        targetPolicies={base}
      />
    );

    expect(screen.getByText(/No policy rule differences between v2 and v2/i)).toBeInTheDocument();
    expect(screen.queryByText(/High-Risk Policy Change Detected/i)).not.toBeInTheDocument();
    expect(screen.getByText("+0 Added")).toBeInTheDocument();
    expect(screen.getByText("~0 Modified")).toBeInTheDocument();
    expect(screen.getByText("-0 Removed")).toBeInTheDocument();
    expect(screen.getByText("3 Unchanged")).toBeInTheDocument();
  });

  it("renders field-level before/after pills when effect, principal, resource, and conditions change", () => {
    const v1 = parseCedarPolicies(`
      @id("finance-rule")
      permit (principal in Role::"Analyst", action == Action::"Approve", resource is Invoice)
      when { resource.amount < 1000 };
    `);
    const v2 = parseCedarPolicies(`
      @id("finance-rule")
      forbid (principal in Role::"Intern", action == Action::"Approve", resource is Wire)
      when { resource.amount >= 5000 };
    `);

    render(
      <PolicyVisualDiffView
        baseVersion={1}
        targetVersion={2}
        basePolicies={v1}
        targetPolicies={v2}
      />
    );

    expect(screen.getByText("~1 Modified")).toBeInTheDocument();
    expect(screen.getByText("effect")).toBeInTheDocument();
    expect(screen.getByText("principal")).toBeInTheDocument();
    expect(screen.getByText("resource")).toBeInTheDocument();
    expect(screen.getByText("conditions")).toBeInTheDocument();
    expect(screen.getByText('in Role::"Analyst"')).toBeInTheDocument();
    expect(screen.getByText('in Role::"Intern"')).toBeInTheDocument();
    expect(screen.queryByText(/High-Risk Policy Change Detected/i)).not.toBeInTheDocument();
  });
});
