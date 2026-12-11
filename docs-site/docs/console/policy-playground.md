---
id: policy-playground
title: Developer Policy Playground, Decision Tree & AI Generator
sidebar_label: Policy Playground
---

# Developer Policy Playground, Decision Tree & AI Generator

:::tip Included in Sentinel OSS
The Policy Playground, interactive Causal Decision Tree, **Visual Rule-Match Overlay**, and Natural-Language-to-Cedar generator are included in **Sentinel Open Source Edition** (and Enterprise).
:::

The **Developer Policy Playground** (`apps/policy-playground`, default `:8091`) is an interactive, stateless Cedar authoring and debugging workbench. It shares the same session authentication (including 2FA and OIDC SSO) as the Organization Admin Portal and enforces your **Sentinel Access Policy** (`playground:evaluate` and `playground:generate`).

![Developer Policy Playground with Cedar Editor and Decision Tree](/img/console/08-policy-playground.png)

---

## Step-by-Step Developer Workflow

### 1. Three-Pane Live Cedar Workbench
- **Left Pane — Cedar Schema & Policies (Monaco Editor)**:
  - Author or paste your Cedar `namespace` schema and `@id("...")` `permit`/`forbid` policies with full syntax highlighting and instant compiler diagnostics.
  - Use the built-in **Preset Scenarios** dropdown to load realistic starter models (Brand DAM, Global Corp 4-Level Hierarchy, Smart Grid OT, Media Vault) with one click.
- **Middle Pane — Entity Graph & Request Builder**:
  - Edit the JSON PIP entity graph (users, roles, parent folders/departments, resource attributes) without touching production databases.
  - Specify the test **Principal** (`User::"alice"`), **Action** (`EditMetadata`), **Resource** (`Asset::"hero-banner-q4"`), and optional **Context JSON**.
- **Right Pane — Interactive Cedar AST Decision Tree (`@xyflow/react`)**:
  - Click **Evaluate** to run `POST /api/v1/playground/evaluate` against Sentinel's real Cedar engine.
  - Inspect the color-coded visual **Decision Tree** showing:
    - Final outcome (`ALLOW` in green or `DENY` in red) and evaluation latency (ms)
    - Every individual policy node (`permit` vs. `forbid`), whether it **Matched** or **Did Not Match**, and **why** a `forbid` rule overrode a matching `permit`!
    - Hydrated entity attributes and parent ancestry traversed during evaluation.

### 2. Plain-English to Cedar AI Generator
1. Open the **Generate from Plain English** drawer (requires `playground:generate` permission).
2. Describe your authorization rules in natural language — for example:
   > *"Editors can view and edit assets in their department folder, Publishers can publish or delete any asset, and nobody can edit archived assets."*
3. Click **Generate**. Sentinel calls `POST /api/v1/playground/generate`, compiles the generated Cedar Schema and Policy Set against the real Cedar validator (automatically retrying on any syntax/type error), and loads the compiler-verified result straight into the Playground editors so you can test and refine it immediately!

### 3. Promoting Tested Policies to Production
Once your Cedar schema and policies pass every scenario in the Playground:
1. Copy the verified Schema & Policies (or publish via the Sentinel SDK / CI pipeline).
2. Review the side-by-side Monaco diff in the **Organization Admin Portal → Policy Versions & Rollback** and run a **What-If Historical Audit Replay** before activating (or submitting for **4-Eyes Approval**).
