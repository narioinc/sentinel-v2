---
id: applications-and-policies
title: Applications, Policy Versions, Diffing & 4-Eyes Approval
sidebar_label: Applications & Policy Versions
---

# Applications, Policy Versions, Diffing & 4-Eyes Approval

:::info Edition Availability
- **Sentinel OSS**: Application management, immutable policy versions, instant rollback, Monaco Code & Diff Editor, and **Visual Cedar Views** (Schema Graph, Policy Cards, Access Matrix).
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: Optional **4-Eyes Policy Approval Workflow**, **4-Eyes Visual Rule Diff**, and **What-If Historical Audit Replay**.
:::

After signing in, the default view is **Applications → Policy Versions & Rollback**. Every application registered in your organization appears in the left sidebar along with its active policy version, sub-tenant count, and 24-hour evaluation summary.

![Sentinel Applications and Cedar Policy Versions with Monaco DiffEditor](/img/console/02-policy-versions-diff.png)

### Visual Cedar Views (Included in OSS & Enterprise)

Toggle between **Code** and **Visual** in the policy/schema toolbar to inspect Cedar rules without parsing raw DSL text:

- **Policy Cards & Access Matrix**: Breaks every `permit` and `forbid` rule into scannable **Who / Action / Resource / When-Unless** cards with 1-click **View in Code** line jumping, plus a color-coded **Access Matrix** highlighting `forbid` overrides.

![Visual Policy Cards & Access Matrix](/img/console/15-visual-policy-cards.png)

- **Interactive Schema Graph**: Renders entity types, attributes, `memberOf` hierarchies (including recursive hierarchies), and clickable **Trace Action** Principal → Resource flow arrows.

![Interactive Cedar Schema Graph](/img/console/16-visual-schema-graph.png)

---

## 1. Registering & Selecting Applications

- **Switch Applications**: Click any application card in the left sidebar (for example, `app_brand_dam` — Brand Digital Asset Management) to load its policies, tenants, principals, and API keys.
- **Register a New Application** (`Admin` only): Click **+ Register App** in the sidebar, supply a unique `appId` (e.g. `app_billing_api`), display name, and Cedar namespace (e.g. `BillingApp`). Sentinel creates the application inside your organization and initializes its `default` policy profile.

---

## 2. Managing Named Policy Profiles & Immutable Versions

Inside the **Policy Versions & Rollback** tab:

1. **Policy Profile Selector** (top-left of the panel):
   - Every application starts with a `default` policy profile and can hold multiple named profiles (e.g. `enterprise-readonly`, `hipaa-strict`) assigned to different sub-tenants.
   - Use the dropdown to switch between profiles; the badge shows how many sub-tenants currently point to that profile.
2. **Immutable Version Timeline (`v1..vN`)**:
   - Every publish allocates a strictly monotonic server-side version (`v1`, `v2`, `v3`...) with its SHA-256 checksum, author, timestamp, and change notes.
   - The currently live version is highlighted with an **Active** badge.
3. **Side-by-Side Cedar DiffEditor (Monaco)**:
   - Click any version in the timeline to inspect its full Cedar **Policies** and **Schema** in the right pane.
   - Toggle **Diff vs. Active** to open the side-by-side Monaco DiffEditor showing exact line-by-line additions (green) and removals (red) compared to the currently active version before promoting or rolling back.
4. **Instant Rollback / Roll-Forward (`< 50 ms`)**:
   - Select any historical or newly published version, enter an audit **Reason** (e.g. *"Rollback breaking Viewer change"*), and click **Activate / Rollback**.
   - Sentinel updates PostgreSQL atomically and broadcasts a Redis Pub/Sub invalidation event so every clustered PDP pod switches versions in under 50 ms.

---

## 3. Optional 4-Eyes Policy Approval Workflow

At the top of the **Policy Versions & Rollback** left column, Org Admins see the **4-Eyes Policy Approval** governance bar:

- **Default State (`Off`)**: Administrators can activate or roll back versions directly with one click (ideal for dev/staging or small teams).
- **Enabling 4-Eyes (`Enable 4-Eyes`)**:
  1. Click **Enable 4-Eyes** (calls `PUT /api/v1/apps/{appId}/governance/settings` with `requireFourEyesApproval: true`).
  2. Direct activation is now blocked by the backend (`409 Conflict`) so no single engineer can push an unreviewed policy to production.
  3. Select a candidate version (e.g. `v3`), enter a promotion reason, and click **Request Approval (v3)**.
  4. Sentinel automatically runs a **"What-If" Historical Audit Replay** against recent production decisions and attaches the impact counts (`Allow → Deny` and `Deny → Allow`) directly to the pending approval ticket!
  5. A **second Org Admin** sees the ticket under **Pending Approvals** (the **Approve** button is disabled for the requester themselves, enforced both in the UI and with `409 Conflict` on the backend) and clicks **Approve** (auto-activating the policy immediately) or **Reject**.
- **Disabling 4-Eyes (`Disable 4-Eyes`)**: Click **Disable 4-Eyes** at any time to return to direct one-click activation.
