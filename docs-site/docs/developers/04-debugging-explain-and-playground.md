---
id: debugging-explain-and-playground
title: 4. Policy Debugging (/explain & Playground UI)
---

# Debugging Decisions with `/explain` & the Policy Playground UI

## 1. App-Connected Diagnostic API (`POST /api/v1/apps/{appId}/authorize/explain`)
Raw Cedar `IsAuthorized` hides matched `permit` policies whenever a `forbid` policy overrides them, and returns an empty reason list (`[]`) on an implicit deny.

`/explain` evaluates both the full bundle **and** each `@id(...)` policy in isolation against the exact hydrated entity graph, returning:
* **`policyTraces[]`**: Classifies every policy as `MatchedAndPermitted`, `MatchedPermitOverriddenByForbid`, `MatchedForbidAndDenied`, `Unmatched`, or `EvaluationError`.
* **`hydratedSnapshot`**: Shows the merged `Principal` (roles + attributes), `Resource` (ancestors + attributes), data provenance (`PIPStore`, `AssetProjection`, `TransientRequestOverride`), `activeTemporaryRoles`, and `recentlyExpiredRoles`.
* **`draftPolicies` / `targetPolicyVersion` (Zero-State What-If Mode)**: Test unsaved `.cedar` edits or compare against an older policy version without publishing!

## 2. Self-Service Developer Policy Playground UI (`ui/policy-playground`)
Open the **Developer Policy Playground** (`http://localhost:3001`) to test Cedar policies visually before onboarding:

1. **Pane 1 (Cedar DSL Editor)**: Paste or write your `.cedar` policies (or choose from built-in RBAC, ABAC, Legal-Hold Forbid, and M2M presets).
2. **Pane 2 (Principal, Role & Resource Builder)**: Enter a Principal (`User`, `ServicePrincipal`, or `ExternalApp`), comma-separated Roles, Principal JSON attributes, Resource Type/ID/attributes, and Action.
3. **Pane 3 (Interactive Visual Policy Decision Tree)**: Powered by `POST /api/v1/playground/evaluate` and React Flow (`@xyflow/react`), renders:
   * `RootDecision` (`PERMIT_AND_NOT_FORBID`) $\rightarrow$ `ForbidGate` & `PermitGate`
   * Individual `@id(...)` Policy Nodes
   * `PrincipalScope`, `ActionScope`, `ResourceScope`, and recursive `when` / `unless` expression AST nodes (`&&`, `||`, `==`, `>=`, `contains`, `isInRange`) with **animated green (`ALLOW`) or red (`DENY`) causal path edges** and resolved runtime operand values.
