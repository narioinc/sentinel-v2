---
id: admin-portal-policy-versions
title: Policy Versions & Instant Rollback
---

# Admin Portal: Policy Versions, Policy Profiles & Instant Rollback

:::info Edition Availability
- **Sentinel OSS**: Immutable policy versions, Policy Profiles, instant rollback, Monaco DiffEditor, and Visual Schema/Policy views.
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: Optional **4-Eyes Policy Approval** enforcement and **4-Eyes Visual Rule Diff**.
:::

The **Policy Versions & Rollback** workspace (`Applications` → select an app → **Policy Versions & Rollback** tab) is the primary governance interface for inspecting, comparing, publishing, and rolling back Cedar policy bundles across every registered application.

![Admin Portal — Policy Versions, Policy Profile Selector & Instant Rollback](/img/admin-policy-versions.png)

---

## UI Elements & Administrator Capabilities

| UI Element | Location | What the Administrator Can Do | Backing API |
| --- | --- | --- | --- |
| **Register Application** button | Top-right header | Opens a modal to onboard a new application (`appId`, unique Cedar `namespace`, `displayName`). Automatically provisions the `"default"` Policy Profile. | `POST /api/v1/admin/apps` |
| **Registered Apps** sidebar | Left pane | Lists every registered application with its active version badge (`vN ACTIVE`), `appId`, Cedar `namespace`, total versions, 24h evaluation count, and an amber `Rolled back (Latest: vN)` indicator whenever `activeVersion < latestVersion`. | `GET /api/v1/admin/apps` |
| **Policy Profile** dropdown | Top of version list | Switches between `"default"` and any named Policy Profiles registered under the selected app (e.g., `enterprise-readonly`), showing active version, total versions, and assigned tenant count. | `GET /api/v1/apps/{appId}/policies` |
| **`+ Publish Next (vN+1)`** button | Above version cards | Opens the publish modal pre-filled with the active version's `.cedarschema` and `.cedar` source. The API strictly allocates `latest_version + 1` (client-supplied version numbers are never accepted). | `POST /api/v1/apps/{appId}/policies/{policyId}/bundles` |
| **Immutable Versions** list | Left-middle column | Displays all immutable versions (`vN..v1`) for the selected Policy Profile with `ACTIVE` / `LATEST` badges, change notes, SHA-256 checksum prefix, and author. Clicking any version loads it into the editor. | `GET /api/v1/apps/{appId}/policies/{policyId}/versions` |
| **Policies (`.cedar`) / Schema (`.cedarschema`)** toggle | Editor toolbar | Switches the Monaco code viewer between the version's Cedar policy rules and its Cedar schema definition. | `GET /api/v1/apps/{appId}/policies/{policyId}/versions/{version}` |
| **Diff vs Active** checkbox | Editor toolbar (when viewing a non-active version) | Toggles a side-by-side Monaco DiffEditor comparing the currently active version (left) against the selected historical version (right). | Client-side Monaco Diff |
| **`Set vX as Active`** button | Editor toolbar (when viewing a non-active version) | Opens the confirmation modal requiring a mandatory compliance/incident reason, then atomically activates `vX` (Rollback or Roll-Forward) without deleting any versions. | `POST /api/v1/apps/{appId}/policies/{policyId}/versions/{version}/activate` |
| **Activation & Rollback Audit Log** | Bottom of version column | Chronological ledger of every `Publish`, `Rollback`, and `RollForward` transition for the selected Policy Profile, including `fromVersion → toVersion`, actor, and audit reason. | `GET /api/v1/apps/{appId}/policy-bundles/activations?policyId=...` |

---

## Administrator Workflows

### 1. Performing a Zero-Downtime Rollback
1. Select the affected application in the **Registered Apps** sidebar.
2. In the **Policy Profile** dropdown, choose `"default"` or the specific profile (e.g., `enterprise-readonly`).
3. Click the last known-good version (e.g., `v1`) in **Immutable Versions**.
4. Keep **Diff vs Active** checked to verify the exact `.cedar` and `.cedarschema` differences against the broken active version.
5. Click **Set v1 as Active**, enter a mandatory audit reason (e.g., `"INC-5102: Reverting v2 regression blocking regional editors"`), and confirm.
6. **Cluster Propagation**: PostgreSQL updates `active_version` atomically, appends a `Rollback` record to `policy_activation_history`, and Redis Pub/Sub (`sentinel:active-version-changed`) hot-swaps every `authz-pdp-api` pod in `< 50 ms` without recompiling cached bundles.

### 2. Publishing a Hotfix After a Rollback
* Click **`+ Publish Next (vN+1)`** while viewing the rolled-back policy.
* Edit the schema/policies, enter change notes, and submit.
* The API strictly compiles and validates the bundle via `MonoCloud.Cedar` and assigns **`v3` (`latestVersion + 1`)**—preserving both `v1` and the faulty `v2` permanently for forensic auditing.
