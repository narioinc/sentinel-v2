---
id: admin-portal-and-rollback
title: 4. Admin Portal, Versioning & Instant Rollback
---

# Operating the Platform Admin Portal & Policy Rollbacks

The **Platform Administrator Portal** (`ui/platform-admin-portal`) gives governance teams complete visibility and instant rollback control over every application registered on the PaaS.

## Server-Owned Versioning Semantics
* Application teams **cannot** specify, overwrite, or delete version numbers.
* Every `POST /api/v1/apps/{appId}/policy-bundles` call locks the application row (`SELECT ... FOR UPDATE`), allocates `latest_version + 1`, writes an immutable snapshot to `policy_bundle_versions`, sets `active_version = latest_version`, and records a `Publish` entry in `policy_activation_history`.

## Performing a Zero-Downtime Policy Rollback
1. Open the **Platform Admin Portal** and select the target application in the left **Registered Apps** sidebar.
2. Under **Policy Versions & Rollback**, click any historical version (e.g., `v1` while `v2` is `ACTIVE`).
3. Keep **Diff vs Active** checked to inspect the line-by-line side-by-side Monaco Diff between the currently active policy and `v1`.
4. Click **Set v1 as Active**, enter a mandatory compliance/incident reason (e.g., `"Rolling back v2 regression blocking regional editors"`), and confirm.
5. **What Happens Under the Hood**:
   * `apps.active_version` updates atomically to `1` (`v2` is **preserved** in `policy_bundle_versions`, and the app card shows an amber `Rolled back (Latest: v2)` badge).
   * Redis Pub/Sub broadcasts `rbac_v3:active-version-changed` so every `authz-pdp-api` pod switches its active pointer in `< 50 ms` (zero recompilation if `v1` is already warm in cache!).
   * If developers later publish a fix, the API allocates **`v3` (`latest_version + 1`)**, preserving `v1` and `v2` permanently for auditability.
