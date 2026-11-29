---
id: admin-portal-audit-trail
title: Global Audit Trail Explorer
---

# Admin Portal: Global Audit Trail Explorer

The **Global Audit Trail** view (top navigation bar → **Global Audit Trail**) provides security, compliance, and platform teams with a single cross-application explorer unifying **policy mutations**, **PDP authorization evaluations**, and **role grants**.

![Admin Portal — Cross-Application Global Audit Trail](/img/admin-audit-trail.png)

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
