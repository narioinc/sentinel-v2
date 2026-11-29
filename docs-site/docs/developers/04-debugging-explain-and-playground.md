---
id: debugging-explain-and-playground
title: 4. Policy Debugging (/explain & Playground UI)
---

# Debugging Decisions with `/explain` & the Policy Playground UI

## 1. App-Connected Diagnostic API (`POST /api/v1/apps/{appId}/authorize/explain`)

Raw Cedar `IsAuthorized` hides matched `permit` policies whenever a `forbid` policy overrides them, and returns an empty reason list (`[]`) on an implicit deny.

`/explain` evaluates both the full bundle **and** each `@id(...)` policy in isolation against the exact hydrated entity graph (supporting optional `tenantId`, `policyId`, `targetPolicyVersion`, `draftPolicies`, and `draftSchema`), returning:
* **`policyTraces[]`**: Classifies every policy as `MatchedAndPermitted`, `MatchedPermitOverriddenByForbid`, `MatchedForbidAndDenied`, `Unmatched`, or `EvaluationError`.
* **`hydratedSnapshot`**: Shows the merged `Principal` (roles + attributes), `Resource` (ancestors + attributes), data provenance (`PIPStore`, `AssetProjection`, `TransientRequestOverride`), `activeTemporaryRoles`, and `recentlyExpiredRoles`.
* **`draftPolicies` / `draftSchema` / `targetPolicyVersion` (Zero-State What-If Mode)**: Test unsaved `.cedar` or `.cedarschema` edits or compare against an older policy version without publishing.

## 2. Standalone Developer Policy Playground (`apps/policy-playground`)

The **Developer Policy Playground** is deployed as its own standalone, developer-facing React app (`apps/policy-playground`, completely separated from the internal-only Admin Portal) so engineers can author and test both schemas and policies visually:

1. **Pane 1 — Dual Cedar Schema & Policy Editor (`Split` / `Schema` / `Policies`)**:
   * **Split View (default)** displays `1a. Cedar Schema (.cedarschema)` and `1b. Cedar Policies (.cedar)` simultaneously in Monaco editors with Cedar syntax highlighting.
   * **Strict Schema Toggle**: Checked by default, sending both `schema` and `policies` to `POST /api/v1/playground/evaluate` so `MonoCloud.Cedar` catches entity/attribute/action type errors immediately. Uncheck for quick schemaless prototyping.
   * Includes 3 pre-populated `.cedarschema` + `.cedar` presets (**RBAC + Legal-Hold Forbid**, **Pure ABAC Clearance & Region**, and **App-to-App M2M ExternalApp**).
2. **Pane 2 — Principal, Role & Resource Builder**: Enter a Principal (`User`, `ServicePrincipal`, or `ExternalApp`), comma-separated Roles, Principal JSON attributes, Resource Type/ID/attributes, and Action.
3. **Pane 3 — Interactive Visual Policy Decision Tree**: Powered by `POST /api/v1/playground/evaluate` and React Flow (`@xyflow/react`), renders:
   * `RootDecision` (`PERMIT_AND_NOT_FORBID`) → `ForbidGate` & `PermitGate`
   * Individual `@id(...)` Policy Nodes
   * `PrincipalScope`, `ActionScope`, `ResourceScope`, and recursive `when` / `unless` expression AST nodes (`&&`, `||`, `==`, `>=`, `contains`, `isInRange`) with **animated green (`ALLOW`) or red (`DENY`) causal path edges** and resolved runtime operand values.

![Developer Policy Playground — Split Cedar Schema + Policy Editor & Causal Decision Tree](/img/playground-decision-tree.png)
