---
id: admin-portal-m2m-jit
title: M2M & Temporary JIT Roles
---

# Admin Portal: M2M Clients & Temporary JIT Roles

The **M2M & Temporary JIT Roles** tab (`Applications` → select an app → **M2M & Temporary JIT Roles**) manages time-bounded Just-in-Time (JIT) privilege elevations for human users and provides visibility into permanent and service-principal role grants.

---

## UI Elements & Administrator Capabilities

| UI Element | Location | What the Administrator Can Do | Backing API |
| --- | --- | --- | --- |
| **Grant Temporary (JIT) Role** form | Top card | Elevates a `User` into a specific Cedar `Role` for a strictly bounded window (`1` to `4320` minutes / 72 hours) with a mandatory compliance/incident justification reason. | `POST /api/v1/apps/{appId}/principals/User/{userId}/temporary-roles` |
| **User ID** input | JIT form | Target principal ID (e.g., `bob`). | Request path `{principalId}` |
| **Role ID** input | JIT form | Target Cedar Role entity ID (e.g., `EmergencyReleaseApprover`, `Publisher`). | Request body `roleId` |
| **Duration (minutes)** input | JIT form | Time-to-live in minutes (`1`–`4320`). Server computes `expiresAtUtc = now + durationMinutes`. | Request body `durationMinutes` |
| **Audit Reason** input | JIT form | Mandatory ticket/incident justification stored permanently in `principal_role_grants` and surfaced in the Global Audit Trail. | Request body `reason` |
| **Role Grants** table | Main ledger | Lists all `Permanent` and `Temporary` role grants for the selected app, showing Principal (`Type::"Id"`), Role, Grant Type, live `Active` / `Expired` / `Revoked` badge, remaining TTL countdown, reason, and granter. | `GET /api/v1/apps/{appId}/role-grants` |
| **Revoke** action button | Per active grant row | Immediately revokes an active grant (`status = 'Revoked'`) and broadcasts a Redis entity-eviction event (`sentinel:entity-evict`) so PDP pods drop the role immediately. | `DELETE /api/v1/apps/{appId}/principals/{type}/{id}/role-grants/{grantId}` |

---

## Zero-Drift Expiration & Cache Invalidation

1. **Evaluation-Time Wall-Clock Check**: Even if a grant is still inside `HybridCache`, `TimeAwareEntitySliceHydrator` checks `grant.ExpiresAtUtc <= TimeProvider.GetUtcNow()` on every authorization request. At `expiresAtUtc + 1 ms`, the role is excluded with **zero drift**.
2. **Instant Revocation Broadcast**: Clicking **Revoke** updates PostgreSQL and publishes `sentinel:entity-evict` over Redis Pub/Sub so every PDP pod clears its cached slice for that principal immediately.
3. **Background Hygiene**: `TemporaryRoleExpiryWorker` runs in `authz-worker` every 20 seconds (`FOR UPDATE SKIP LOCKED`) to mark expired rows as `Expired` for compliance reporting.
