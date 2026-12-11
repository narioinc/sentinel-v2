import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { computeRuleMatchCards, RuleMatchOverlay } from "./RuleMatchOverlay";
import { PlaygroundEvaluateResponse } from "../cedar";

const SAMPLE_POLICIES = `
@id("editor-dept-edit")
permit (
  principal in FleetMediaApp::Role::"Editor",
  action in [FleetMediaApp::Action::"View", FleetMediaApp::Action::"Edit"],
  resource is FleetMediaApp::Asset
)
when {
  principal.departmentId == resource.departmentId &&
  resource.status == "Draft"
};

@id("legal-hold-forbid")
forbid (
  principal,
  action in [FleetMediaApp::Action::"Edit", FleetMediaApp::Action::"Delete"],
  resource is FleetMediaApp::Asset
)
when {
  resource.legalHold == true
};

@id("viewer-readonly")
permit (
  principal in FleetMediaApp::Role::"Viewer",
  action == FleetMediaApp::Action::"View",
  resource
);
`;

describe("RuleMatchOverlay", () => {
  it("highlights blocking forbid (red), overridden permit (amber), and non-matching rules (dimmed)", () => {
    const result: PlaygroundEvaluateResponse = {
      allowed: false,
      decision: "Deny",
      resolutionOutcome: "ExplicitForbid",
      summary: "Blocked by legal-hold-forbid",
      determiningPolicies: ["legal-hold-forbid"],
      compilerWarningsOrErrors: [],
      evaluationDurationMs: 2,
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
          },
          {
            nodeId: "p3",
            nodeType: "Policy",
            label: "viewer-readonly",
            policyId: "viewer-readonly",
            effect: "Permit",
            evaluatedResult: false,
            isOnCausalPath: false
          }
        ]
      }
    };

    const cards = computeRuleMatchCards(SAMPLE_POLICIES, result);
    expect(cards.map((c) => [c.policy.id, c.matchState])).toEqual([
      ["legal-hold-forbid", "blocking-forbid"],
      ["editor-dept-edit", "overridden-permit"],
      ["viewer-readonly", "non-matching"]
    ]);

    const { container } = render(
      <RuleMatchOverlay policiesText={SAMPLE_POLICIES} result={result} />
    );
    expect(screen.getByText(/REQUEST DENIED/i)).toBeInTheDocument();
    expect(screen.getByText("1 Blocking Forbid")).toBeInTheDocument();
    expect(screen.getByText("1 Overridden Permit")).toBeInTheDocument();
    expect(screen.getByText("1 Non-Matching")).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="blocking-forbid"]')).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="overridden-permit"]')).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="non-matching"]')).toBeInTheDocument();
  });

  it("highlights matched permit in green when request is ALLOWED", () => {
    const result: PlaygroundEvaluateResponse = {
      allowed: true,
      decision: "Allow",
      resolutionOutcome: "ExplicitPermit",
      summary: "Allowed by editor-dept-edit",
      determiningPolicies: ["editor-dept-edit"],
      compilerWarningsOrErrors: [],
      evaluationDurationMs: 1,
      decisionTree: {
        nodeId: "root",
        nodeType: "Decision",
        label: "Allow",
        evaluatedResult: true,
        isOnCausalPath: true
      }
    };

    const { container } = render(
      <RuleMatchOverlay policiesText={SAMPLE_POLICIES} result={result} />
    );
    expect(screen.getByText(/REQUEST ALLOWED/i)).toBeInTheDocument();
    expect(screen.getByText("1 Matching Permit")).toBeInTheDocument();
    expect(screen.getByText("2 Non-Matching")).toBeInTheDocument();
    expect(container.querySelector('[data-match-state="matched-permit"]')).toBeInTheDocument();
  });

  it("dims all cards on Default Deny when no policies match", () => {
    const result: PlaygroundEvaluateResponse = {
      allowed: false,
      decision: "Deny",
      resolutionOutcome: "DefaultDeny",
      summary: "No permit policies matched",
      determiningPolicies: [],
      compilerWarningsOrErrors: [],
      evaluationDurationMs: 1,
      decisionTree: {
        nodeId: "root",
        nodeType: "Decision",
        label: "Deny",
        evaluatedResult: false,
        isOnCausalPath: true
      }
    };

    const { container } = render(
      <RuleMatchOverlay policiesText={SAMPLE_POLICIES} result={result} />
    );
    expect(screen.getByText("3 Non-Matching")).toBeInTheDocument();
    expect(container.querySelectorAll('[data-match-state="non-matching"]').length).toBe(3);
  });
});
