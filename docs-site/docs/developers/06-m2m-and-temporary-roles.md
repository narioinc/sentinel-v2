---
id: m2m-and-temporary-roles
title: 6. Non-User M2M Principals & Temporary JIT Roles
---

# Non-User M2M Principals & Temporary JIT Roles

## 1. Non-User Principals & Cross-App (M2M) Calls
Applications frequently run background workers (`ServicePrincipal`s like media transcoders or virus scanners) or receive machine-to-machine (M2M) calls from peer applications (`ExternalApp`s using OAuth2 `client_credentials` tokens).

### Registering an M2M Peer Application or Service Principal
```bash
curl -X POST http://localhost:8080/api/v1/apps/app_media_vault/service-principals \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_media_vault" \
  -d '{
    "principalType": "ExternalApp",
    "principalId": "app_analytics_02",
    "oauthClientId": "client_analytics_prod_02",
    "assignedRoles": ["CrossAppAnalytics", "AssetReader"],
    "attributes": {
      "callerAppId": "app_analytics_02",
      "allowedScopes": ["assets.metadata.read"]
    }
  }'
```
Once registered, `client_analytics_prod_02` is permitted to invoke `/api/v1/apps/app_media_vault/authorize/*` checks (while remaining blocked from mutating `app_media_vault`'s policies!).

---

## 2. Short-Lived Temporary (Just-in-Time) User Roles
Application Administrators can grant a user a temporary role (1 minute up to 72 hours) so the user can finish an urgent release, audit, or maintenance workflow:

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_media_vault/principals/User/bob/temporary-roles \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_media_vault" \
  -d '{
    "roleId": "EmergencyReleaseApprover",
    "durationMinutes": 30,
    "reason": "INC-4821: Complete emergency keynote publish"
  }'
```

### Zero-Drift Expiration Guarantee
Sentinel RBAC v3 does **not** rely solely on background cron jobs to strip expired roles:
1. **Wall-Clock Evaluation Filter (`0 ms` Stale Window)**: Every `/can`, `/permissions`, and `/explain` call compares `grant.ExpiresAtUtc > TimeProvider.GetUtcNow()` in memory before attaching the role to the user's Cedar entity parents. At `expiresAtUtc + 1 ms`, the role is immediately excluded.
2. **Diagnostic Visibility**: `/explain` populates `hydratedSnapshot.recentlyExpiredRoles` so developers and admins immediately know if a request was denied because a temporary role just expired.
3. **Background Hygiene Reaper**: `TemporaryRoleExpiryWorker` sweeps PostgreSQL (`FOR UPDATE SKIP LOCKED`) every 20 seconds to transition `status = 'Active' -> 'Expired'` for compliance auditing.
