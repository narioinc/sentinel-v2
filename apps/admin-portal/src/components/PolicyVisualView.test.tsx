import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { PolicyVisualView } from "./PolicyVisualView";
import { parseCedarPolicies, parseCedarSchema } from "../utils/cedarVisualParser";

const SCHEMA = parseCedarSchema(`
namespace BrandDamApp {
  entity Role;
  entity User in [Role];
  entity Asset { owner: User, isArchived: Bool };
  action "View", "EditMetadata", "Delete" appliesTo {
    principal: [User],
    resource: [Asset]
  };
}
`);

const POLICIES = parseCedarPolicies(`@id("viewer-read")
permit (
  principal in BrandDamApp::Role::"Viewer",
  action == BrandDamApp::Action::"View",
  resource is BrandDamApp::Asset
);

@id("owner-edit")
permit (
  principal,
  action == BrandDamApp::Action::"EditMetadata",
  resource is BrandDamApp::Asset
)
when {
  resource.owner == principal
};

@id("forbid-archived-mutations")
forbid (
  principal,
  action in [BrandDamApp::Action::"EditMetadata", BrandDamApp::Action::"Delete"],
  resource is BrandDamApp::Asset
)
when {
  resource.isArchived == true
};`);

describe("PolicyVisualView", () => {
  it("renders empty state when there are no policies", () => {
    render(<PolicyVisualView policies={[]} schema={SCHEMA} />);
    expect(screen.getByText(/No Cedar policy statements found/i)).toBeInTheDocument();
  });

  it("renders summary badges, policy cards, filters, search, and jump-to-line callback", async () => {
    const user = userEvent.setup();
    const onJump = vi.fn();
    render(<PolicyVisualView policies={POLICIES} schema={SCHEMA} onJumpToLine={onJump} />);

    // Summary stats
    expect(screen.getByText("2 Permit")).toBeInTheDocument();
    expect(screen.getByText("1 Forbid")).toBeInTheDocument();
    expect(screen.getByText("2 Conditional")).toBeInTheDocument();

    // All 3 policy cards visible
    expect(screen.getByText("viewer-read")).toBeInTheDocument();
    expect(screen.getByText("owner-edit")).toBeInTheDocument();
    expect(screen.getByText("forbid-archived-mutations")).toBeInTheDocument();

    // Filter to forbid only
    await user.click(screen.getByRole("button", { name: /^forbid$/i }));
    expect(screen.queryByText("viewer-read")).not.toBeInTheDocument();
    expect(screen.getByText("forbid-archived-mutations")).toBeInTheDocument();

    // Jump to code from forbid card (starts on line 18)
    await user.click(screen.getByRole("button", { name: /View in Code/i }));
    expect(onJump).toHaveBeenCalledWith(18);

    // Reset to all and search by condition text
    await user.click(screen.getByRole("button", { name: /^all$/i }));
    const searchInput = screen.getByPlaceholderText(/Filter by @id, role, action/i);
    await user.type(searchInput, "resource.owner");
    expect(screen.getByText("owner-edit")).toBeInTheDocument();
    expect(screen.queryByText("viewer-read")).not.toBeInTheDocument();
  });

  it("switches to Access Matrix, inspects a guardrail cell, and jumps to contributing rule", async () => {
    const user = userEvent.setup();
    const onJump = vi.fn();
    render(<PolicyVisualView policies={POLICIES} schema={SCHEMA} onJumpToLine={onJump} />);

    await user.click(screen.getByRole("button", { name: /Access Matrix/i }));

    // Matrix headers & rows
    expect(screen.getByText("Principal / Role")).toBeInTheDocument();
    expect(screen.getByText('in Role::"Viewer"')).toBeInTheDocument();
    expect(screen.getByText("Any Principal")).toBeInTheDocument();

    // Click the PERMIT + FORBID* guardrail cell (EditMetadata)
    const guardrailButtons = screen.getAllByRole("button", { name: "PERMIT + FORBID*" });
    expect(guardrailButtons.length).toBeGreaterThan(0);
    await user.click(guardrailButtons[0]);

    // Detail drawer lists both contributing rules
    expect(screen.getByText("forbid-archived-mutations")).toBeInTheDocument();
    expect(screen.getByText("owner-edit")).toBeInTheDocument();

    // Click line jump button in drawer
    await user.click(screen.getByRole("button", { name: "L18" }));
    expect(onJump).toHaveBeenCalledWith(18);

    // Close drawer
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByText("forbid-archived-mutations")).not.toBeInTheDocument();
  });
});
