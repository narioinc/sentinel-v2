import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SchemaGraphView } from "./SchemaGraphView";
import { parseCedarSchema } from "../utils/cedarVisualParser";

const SAMPLE_SCHEMA = parseCedarSchema(`
namespace BrandDamApp {
  entity Role;
  entity Folder in [Folder];
  entity User in [Role];
  entity Asset in [Folder] {
    owner: User,
    isArchived: Bool,
    watermark?: String
  };
  action "View", "Delete" appliesTo {
    principal: [User],
    resource: [Asset, Folder],
    context: {
      mfaVerified: Bool
    }
  };
}
`);

describe("SchemaGraphView", () => {
  it("renders empty message for blank schema and warning for malformed JSON", () => {
    const { rerender } = render(<SchemaGraphView schema={parseCedarSchema("")} />);
    expect(screen.getByText(/No entities or actions found/i)).toBeInTheDocument();

    rerender(<SchemaGraphView schema={parseCedarSchema("{ bad json")} />);
    expect(screen.getByText(/Invalid JSON schema/i)).toBeInTheDocument();
  });

  it("renders namespace stats, entity cards, attributes, and recursive hierarchy badge", () => {
    render(<SchemaGraphView schema={SAMPLE_SCHEMA} />);

    expect(screen.getByText("BrandDamApp")).toBeInTheDocument();
    expect(screen.getByText("4 Entities")).toBeInTheDocument();
    expect(screen.getByText("2 Actions")).toBeInTheDocument();

    expect(screen.getByText("Role")).toBeInTheDocument();
    expect(screen.getAllByText("User").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Folder")).toBeInTheDocument();
    expect(screen.getByText("Asset")).toBeInTheDocument();

    expect(screen.getByText(/Recursive hierarchy \(Folder ⊂ Folder\)/i)).toBeInTheDocument();
    expect(screen.getByText("owner")).toBeInTheDocument();
    expect(screen.getByText("isArchived")).toBeInTheDocument();
    expect(screen.getByText("watermark")).toBeInTheDocument();
  });

  it("traces an action on click, renders dashed action edges, and displays context attributes", async () => {
    const user = userEvent.setup();
    const { container } = render(<SchemaGraphView schema={SAMPLE_SCHEMA} />);

    // Initially no dashed action flow paths
    expect(container.querySelectorAll('path[stroke-dasharray="6 4"]').length).toBe(0);

    await user.click(screen.getByRole("button", { name: "Delete" }));

    // 1 principal (User) x 2 resources (Asset, Folder) = 2 dashed action arrows
    expect(container.querySelectorAll('path[stroke-dasharray="6 4"]').length).toBe(2);
    expect(screen.getByText('Action::"Delete"')).toBeInTheDocument();
    expect(screen.getByText(/mfaVerified/)).toBeInTheDocument();

    // Clear selection removes inspector and dashed edges
    await user.click(screen.getByRole("button", { name: /Clear selection/i }));
    expect(container.querySelectorAll('path[stroke-dasharray="6 4"]').length).toBe(0);
    expect(screen.queryByText('Action::"Delete"')).not.toBeInTheDocument();
  });

  it("opens entity inspector when clicking an entity card", async () => {
    const user = userEvent.setup();
    render(<SchemaGraphView schema={SAMPLE_SCHEMA} />);

    await user.click(screen.getByText("Asset"));
    expect(screen.getByText("BrandDamApp::Asset")).toBeInTheDocument();
    expect(screen.getByText(/3 attributes/i)).toBeInTheDocument();
    expect(screen.getByText(/View, Delete/)).toBeInTheDocument();
  });

  it("updates zoom percentage via zoom in, zoom out, and reset controls", async () => {
    const user = userEvent.setup();
    render(<SchemaGraphView schema={SAMPLE_SCHEMA} />);

    expect(screen.getByText("100%")).toBeInTheDocument();

    await user.click(screen.getByTitle("Zoom in"));
    expect(screen.getByText("110%")).toBeInTheDocument();

    await user.click(screen.getByTitle("Zoom out"));
    await user.click(screen.getByTitle("Zoom out"));
    expect(screen.getByText("90%")).toBeInTheDocument();

    await user.click(screen.getByTitle("Reset view & selection"));
    expect(screen.getByText("100%")).toBeInTheDocument();
  });
});
