import { describe, expect, it } from "vitest";
import {
  buildAccessMatrix,
  diffCedarPolicies,
  parseCedarPolicies,
  parseCedarSchema
} from "./cedarVisualParser";

describe("parseCedarSchema (.cedarschema DSL)", () => {
  it("returns empty schema for blank input", () => {
    const res = parseCedarSchema("   \n  ");
    expect(res.format).toBe("empty");
    expect(res.entities).toEqual([]);
    expect(res.actions).toEqual([]);
    expect(res.namespaces).toEqual([]);
  });

  it("parses BrandDamApp schema with recursive hierarchy, attributes, and roles", () => {
    const dsl = `
      // Leading comment
      namespace BrandDamApp {
        entity Role;
        entity Folder in [Folder];
        entity User in [Role];
        entity Asset in [Folder] {
          owner: User,
          isArchived: Bool,
          tags?: Set<String>
        };
        /* Multi-line
           action comment */
        action "View", "Download", "Delete" appliesTo {
          principal: [User],
          resource: [Asset, Folder],
          context: {
            ipAddress?: String,
            mfaVerified: Bool
          }
        };
      }
    `;

    const res = parseCedarSchema(dsl);
    expect(res.format).toBe("cedarschema");
    expect(res.namespaces).toEqual(["BrandDamApp"]);
    expect(res.entities).toHaveLength(4);

    const byName = Object.fromEntries(res.entities.map((e) => [e.name, e]));
    expect(byName.Role.role).toBe("group");
    expect(byName.User.role).toBe("principal");
    expect(byName.User.memberOf).toEqual(["Role"]);
    expect(byName.Folder.role).toBe("resource");
    expect(byName.Folder.memberOf).toEqual(["Folder"]);
    expect(byName.Asset.role).toBe("resource");
    expect(byName.Asset.memberOf).toEqual(["Folder"]);
    expect(byName.Asset.attributes).toEqual([
      { name: "owner", type: "User", optional: false },
      { name: "isArchived", type: "Bool", optional: false },
      { name: "tags", type: "Set<String>", optional: true }
    ]);

    expect(res.actions).toHaveLength(3);
    expect(res.actions.map((a) => a.name)).toEqual(["View", "Download", "Delete"]);
    expect(res.actions[0].principals).toEqual(["User"]);
    expect(res.actions[0].resources).toEqual(["Asset", "Folder"]);
    expect(res.actions[0].contextAttributes).toEqual([
      { name: "ipAddress", type: "String", optional: true },
      { name: "mfaVerified", type: "Bool", optional: false }
    ]);
  });

  it("supports multiple entities per declaration, '=' syntax, commonTypes, and multiple namespaces", () => {
    const dsl = `
      namespace Core {
        type Money = { amount: Long, currency: String };
        entity Admin, Member = { email: String };
        entity Org;
        action "Manage" appliesTo { principal: [Admin, Member], resource: [Admin, Org] };
      }
      namespace Billing {
        entity Invoice = { total: Core::Money };
        action "Approve" in [Action::"All"] appliesTo { principal: [Core::Admin], resource: [Invoice] };
      }
    `;

    const res = parseCedarSchema(dsl);
    expect(res.namespaces).toEqual(["Core", "Billing"]);
    expect(res.commonTypes).toEqual([
      { name: "Money", definition: "{ amount: Long, currency: String }" }
    ]);

    const admin = res.entities.find((e) => e.name === "Admin")!;
    const member = res.entities.find((e) => e.name === "Member")!;
    const invoice = res.entities.find((e) => e.name === "Invoice")!;
    expect(admin.role).toBe("both"); // both principal and resource!
    expect(member.role).toBe("principal");
    expect(invoice.role).toBe("resource");
    expect(invoice.attributes[0]).toEqual({
      name: "total",
      type: "Core::Money",
      optional: false
    });

    const approve = res.actions.find((a) => a.name === "Approve")!;
    expect(approve.memberOf).toEqual(['Action::"All"']);
  });

  it("parses un-namespaced top-level .cedarschema declarations", () => {
    const dsl = `
      entity User;
      entity Doc;
      action "Read" appliesTo { principal: [User], resource: [Doc] };
    `;
    const res = parseCedarSchema(dsl);
    expect(res.namespaces).toEqual(["(default)"]);
    expect(res.entities.map((e) => e.name)).toEqual(["User", "Doc"]);
    expect(res.actions.map((a) => a.name)).toEqual(["Read"]);
  });
});

describe("parseCedarSchema (Cedar JSON Schema)", () => {
  it("parses valid Cedar JSON schema into normalized entities, actions, and commonTypes", () => {
    const jsonSchema = JSON.stringify({
      FinTech: {
        commonTypes: {
          Geo: { type: "Record", attributes: { country: { type: "String" } } }
        },
        entityTypes: {
          Role: {},
          User: {
            memberOfTypes: ["Role"],
            shape: {
              type: "Record",
              attributes: {
                clearance: { type: "Long", required: true },
                badges: { type: "Set", element: { type: "String" }, required: false }
              }
            }
          },
          Wire: {
            shape: {
              type: "Record",
              attributes: {
                owner: { type: "Entity", name: "User" }
              }
            }
          }
        },
        actions: {
          ApproveWire: {
            appliesTo: {
              principalTypes: ["User"],
              resourceTypes: ["Wire"],
              context: {
                type: "Record",
                attributes: {
                  mfa: { type: "Boolean", required: true }
                }
              }
            }
          }
        }
      }
    });

    const res = parseCedarSchema(jsonSchema);
    expect(res.format).toBe("json");
    expect(res.namespaces).toEqual(["FinTech"]);
    expect(res.commonTypes).toHaveLength(1);
    expect(res.entities).toHaveLength(3);

    const user = res.entities.find((e) => e.name === "User")!;
    expect(user.role).toBe("principal");
    expect(user.memberOf).toEqual(["Role"]);
    expect(user.attributes).toEqual([
      { name: "clearance", type: "Long", optional: false },
      { name: "badges", type: "Set<String>", optional: true }
    ]);

    const wire = res.entities.find((e) => e.name === "Wire")!;
    expect(wire.attributes).toEqual([{ name: "owner", type: "User", optional: false }]);

    expect(res.actions[0].name).toBe("ApproveWire");
    expect(res.actions[0].contextAttributes).toEqual([
      { name: "mfa", type: "Boolean", optional: false }
    ]);
  });

  it("handles malformed JSON schema gracefully with parseWarning", () => {
    const res = parseCedarSchema("{ invalid json");
    expect(res.format).toBe("json");
    expect(res.parseWarning).toMatch(/Invalid JSON schema/i);
    expect(res.entities).toEqual([]);
  });
});

describe("parseCedarPolicies", () => {
  it("parses permits, forbids, annotations, conditions, and accurate line numbers", () => {
    const cedar = `// Header comment
@id("viewer-read")
@advice("Read-only access")
permit (
  principal in App::Role::"Viewer",
  action in [App::Action::"View", App::Action::"Download"],
  resource is App::Asset
);

/* Guardrail */
@id("deny-archived")
forbid (
  principal,
  action == App::Action::"Delete",
  resource is App::Asset
)
when {
  resource.isArchived == true && context.override != "emergency && approved"
}
unless {
  principal.isBreakGlass == true
};`;

    const policies = parseCedarPolicies(cedar);
    expect(policies).toHaveLength(2);

    const p1 = policies[0];
    expect(p1.id).toBe("viewer-read");
    expect(p1.annotations.advice).toBe("Read-only access");
    expect(p1.effect).toBe("permit");
    expect(p1.principalLabel).toBe('in Role::"Viewer"');
    expect(p1.actions).toEqual(["View", "Download"]);
    expect(p1.resourceLabel).toBe("is Asset");
    expect(p1.conditions).toEqual([]);
    expect(p1.startLine).toBe(2);
    expect(p1.endLine).toBe(8);

    const p2 = policies[1];
    expect(p2.id).toBe("deny-archived");
    expect(p2.effect).toBe("forbid");
    expect(p2.principalLabel).toBe("Any Principal");
    expect(p2.actions).toEqual(["Delete"]);
    expect(p2.conditions).toHaveLength(2);
    expect(p2.conditions[0].kind).toBe("when");
    // Ensures && inside string literal is NOT split!
    expect(p2.conditions[0].clauses).toEqual([
      "resource.isArchived == true",
      'context.override != "emergency && approved"'
    ]);
    expect(p2.conditions[1]).toEqual({
      kind: "unless",
      raw: "principal.isBreakGlass == true",
      clauses: ["principal.isBreakGlass == true"]
    });
    expect(p2.startLine).toBe(11);
    expect(p2.endLine).toBe(22);
  });

  it("generates fallback IDs when @id is omitted and handles wildcard actions", () => {
    const cedar = `
      permit (principal in Role::"SuperAdmin", action, resource);
    `;
    const policies = parseCedarPolicies(cedar);
    expect(policies).toHaveLength(1);
    expect(policies[0].id).toBe("policy-1");
    expect(policies[0].actions).toEqual([]);
    expect(policies[0].resourceLabel).toBe("Any Resource");
  });

  it("recovers gracefully when encountering invalid/incomplete tokens", () => {
    const cedar = `
      not_a_valid_statement;
      @id("good-rule")
      permit (principal, action == Action::"Ping", resource);
    `;
    const policies = parseCedarPolicies(cedar);
    expect(policies).toHaveLength(1);
    expect(policies[0].id).toBe("good-rule");
  });
});

describe("buildAccessMatrix", () => {
  it("computes all 6 matrix cell states and Cedar forbid precedence accurately", () => {
    const schema = parseCedarSchema(`
      namespace Demo {
        entity Role;
        entity User in [Role];
        entity Doc;
        action "Read", "Edit", "Delete", "Archive", "Export", "Unused" appliesTo {
          principal: [User],
          resource: [Doc]
        };
      }
    `);

    const policies = parseCedarPolicies(`
      @id("viewer-read")
      permit (principal in Demo::Role::"Viewer", action == Demo::Action::"Read", resource);

      @id("viewer-edit-cond")
      permit (principal in Demo::Role::"Viewer", action == Demo::Action::"Edit", resource)
      when { resource.owner == principal };

      @id("admin-all")
      permit (principal in Demo::Role::"Admin", action, resource);

      @id("forbid-delete-uncond")
      forbid (principal, action == Demo::Action::"Delete", resource);

      @id("forbid-archive-cond")
      forbid (principal, action == Demo::Action::"Archive", resource)
      when { resource.locked == true };
    `);

    const matrix = buildAccessMatrix(schema, policies);
    expect(matrix.columns.map((c) => c.actionName)).toEqual([
      "Read",
      "Edit",
      "Delete",
      "Archive",
      "Export",
      "Unused"
    ]);
    // Specific roles sorted before wildcard Any Principal
    expect(matrix.rows.map((r) => r.principalLabel)).toEqual([
      'in Role::"Viewer"',
      'in Role::"Admin"',
      "Any Principal"
    ]);

    const viewer = matrix.rows[0].cells;
    expect(viewer.Read.status).toBe("permit");
    expect(viewer.Edit.status).toBe("permit-conditional");
    expect(viewer.Delete.status).toBe("forbid");
    expect(viewer.Archive.status).toBe("forbid-conditional");
    expect(viewer.Export.status).toBe("none");
    expect(viewer.Unused.status).toBe("none");

    const admin = matrix.rows[1].cells;
    expect(admin.Read.status).toBe("permit");
    // Unconditional forbid overrides admin-all permit!
    expect(admin.Delete.status).toBe("forbid");
    // Conditional forbid + permit => permit-with-forbid guardrail!
    expect(admin.Archive.status).toBe("permit-with-forbid");
    expect(admin.Archive.permits.map((p) => p.id)).toEqual(["admin-all"]);
    expect(admin.Archive.forbids.map((p) => p.id)).toEqual(["forbid-archive-cond"]);
  });
});

describe("diffCedarPolicies", () => {
  it("classifies added, removed, modified, unchanged rules and flags high-risk changes", () => {
    const base = parseCedarPolicies(`
      @id("unchanged-viewer")
      permit (principal in Role::"Viewer", action == Action::"View", resource);

      @id("editor-edit")
      permit (principal in Role::"Editor", action == Action::"Edit", resource is Asset)
      when { resource.status == "Draft" };

      @id("forbid-archived")
      forbid (principal, action == Action::"Delete", resource is Asset)
      when { resource.isArchived == true };
    `);

    const target = parseCedarPolicies(`
      @id("unchanged-viewer")
      permit (principal in Role::"Viewer", action == Action::"View", resource);

      @id("editor-edit")
      permit (principal in Role::"Editor", action in [Action::"Edit", Action::"Publish"], resource is Asset)
      when { resource.status == "Draft" && context.mfa == true };

      @id("wildcard-emergency")
      permit (principal, action, resource);
    `);

    const diff = diffCedarPolicies(base, target);
    expect(diff.addedCount).toBe(1);
    expect(diff.removedCount).toBe(1);
    expect(diff.modifiedCount).toBe(1);
    expect(diff.unchangedCount).toBe(1);
    expect(diff.removedForbidGuardrails).toEqual(["forbid-archived"]);
    expect(diff.addedWildcardPermits).toEqual(["wildcard-emergency"]);

    const mod = diff.entries.find((e) => e.id === "editor-edit")!;
    expect(mod.status).toBe("modified");
    expect(mod.changes.map((c) => c.field)).toEqual(["actions", "conditions"]);
  });
});
