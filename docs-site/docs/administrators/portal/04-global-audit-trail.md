---
id: admin-portal-audit-trail
title: Audit Trail Explorer (Org & Global)
---

# Audit Trail Explorer (Organization & Service Operator)

Sentinel separates audit visibility cleanly between **end-user Organization Admins** and **Sentinel Service Operators**:

* **Organization Admin Portal (`apps/admin-portal`) → Audit Trail**: Calls `GET /api/v1/org/audit-trail` and shows **only** audit events for applications and entities owned by the caller's organization (`org_id`). Attempting to query another organization's `appId` returns `403 Cross-Organization Access Denied`.
* **Sentinel Service Admin Portal (`apps/service-admin-portal`) → Global Audit Trail**: Operator-only view (authenticated via `X-Platform-Admin-Key`) calling `GET /api/v1/admin/audit-trail` across all organizations and applications in the cluster.

![Admin Portal — Audit Trail Explorer](/img/admin-audit-trail.png)

---

## UI Elements & Administrator Capabilities

| UI Element | Location | What the Administrator Can Do | Backing API |
| --- | --- | --- | --- |
| **KPI Summary Strip** (5 cards) | Top row | Displays live aggregated totals for the active filter set: **Total Events**, **Policy Changes**, **Evaluations (Allow / Deny breakdown)**, **Role Grants**, and **Avg Evaluation Latency (`ms`)**. | `GET /api/v1/admin/audit-trail` (`summary`) |
| **Application** filter dropdown | Filter toolbar | Scopes the trail to `All Applications` or any individual registered `appId`. | Query param `appId` |
| **Category** filter dropdown | Filter toolbar | Filters by `All Categories`, `PolicyChange` (`Publish`/`Rollback`/`RollForward`), `PolicyEvaluation` (`/can`, `/permissions`, `/explain`, fail-closed tenant denials), or `RoleGrant` (`Permanent`/`Temporary`/`Revoked`). | Query param `category` |
| **Outcome** filter dropdown | Filter toolbar | Filters by `All Outcomes`, `Allow`, `Deny`, `Success`, or `Revoked`. Ideal for isolating all `Deny` events during incident triage. | Query param `outcome` |
| **Search** input | Filter toolbar | Free-text case-insensitive search across Actor/Principal, Action, Resource, Tenant ID, Policy ID, and event Summary. | Query param `search` |
| **Auto-Refresh (5s)** toggle & **Refresh** button | Right side of toolbar | Enables live 5-second polling for real-time monitoring during policy rollouts or incident response, or triggers an immediate manual refresh. | React Query `refetchInterval` |
| **Audit Event Ledger** table | Main panel | Displays chronological rows (newest first) with **Timestamp (UTC)**, **Application**, **Category & Event Type**, **Actor / Principal**, **Action & Resource**, **Policy Version**, color-coded **Outcome badge**, **Determining Policies**, and **Duration (`ms`)**. | `GET /api/v1/admin/audit-trail` (`events[]`) |

---

## Common Administrator Investigations

* **Investigating Unexpected Denials**: Set **Category** = `PolicyEvaluation` and **Outcome** = `Deny`. Check the **Summary** and **Determining Policies** column to see whether an explicit `forbid` rule matched, no `permit` matched, or an unregistered/suspended `tenantId` triggered a fail-closed deny.
* **Verifying Change Governance**: Set **Category** = `PolicyChange` to review every `Publish`, `Rollback`, and `RollForward` across all applications, including which Policy Profile (`[default]`, `[enterprise-readonly]`) changed and the compliance reason provided.
* **Auditing JIT Elevations**: Set **Category** = `RoleGrant` to inspect who granted temporary or permanent roles, whether they were app-wide (`app-wide`) or tenant-scoped (`tenant:...`), and their current status (`Active`, `Expired`, `Revoked`).
