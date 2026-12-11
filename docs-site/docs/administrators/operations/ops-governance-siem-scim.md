---
id: ops-governance-siem-scim
title: 4-Eyes Policy Approval, Audit Hash Chain & SCIM 2.0
sidebar_label: Governance, SIEM & SCIM 2.0
---

# 4-Eyes Policy Approval, Audit Hash Chain & SCIM 2.0

:::warning Enterprise Edition (BSL 1.1 → GPLv2 after 4 years)
All features on this page (**What-If Historical Audit Replay**, **4-Eyes Policy Approval**, **Tamper-Evident SHA-256 Audit Hash Chain & SIEM Export**, and **SCIM 2.0 Provisioning**) are part of **Sentinel Enterprise (`ee/`)**, licensed under **BSL 1.1** (converting to **GPL-2.0** after 4 years). They are excluded from public OSS Docker images (`-p:SentinelEdition=oss`) and require an Enterprise build (`-p:SentinelEdition=ee`) with a valid license key.
:::

Sentinel provides strictly additive, org-scoped enterprise governance, compliance, and identity provisioning APIs under `/api/v1/apps/{appId}` with **zero breaking changes** to existing SDKs or policy activation flows.

---

## 1. "What-If" Historical Audit Replay

Before activating a newly published Cedar policy version, replay recent historical `PolicyEvaluation` audit events against the candidate version to detect regressions (`Allow → Deny`) or unintended privilege expansions (`Deny → Allow`).

### Request

```bash
curl -X POST \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sampleSize": 100}' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/policies/default/versions/3/replay
```

### Sample Response (`200 OK`)

```json
{
  "appId": "app_brand_dam",
  "policyId": "default",
  "candidateVersion": 3,
  "totalEvaluated": 42,
  "unchangedCount": 40,
  "allowToDenyCount": 2,
  "denyToAllowCount": 0,
  "skippedOrErrorCount": 0,
  "diffs": [
    {
      "eventId": "evt_9a4f2c10",
      "timestampUtc": "2026-12-08T14:10:02Z",
      "principal": "User::\"alice\"",
      "action": "Action::\"View\"",
      "resource": "Asset::\"hero-banner-q4\"",
      "historicalOutcome": "Allow",
      "candidateOutcome": "Deny",
      "determiningPolicies": ["lockdown-view"]
    }
  ]
}
```

---

## 2. Optional 4-Eyes Policy Approval Workflow

**4-Eyes Policy Approval is opt-in per application (`requireFourEyesApproval: false` by default)** so dev/staging apps or small teams can keep one-click activation while regulated production apps enforce strict **Separation of Duties** (`409 Conflict` on direct activation or self-approval).

### Step 0: Enable (or Disable) 4-Eyes Approval for an Application

Toggle it in the **Organization Admin Portal → Policy Versions & Rollback** or via API:

```bash
# Enable 4-Eyes Policy Approval (Admin only)
curl -X PUT \
  -b admin_cookies.txt \
  -H "Content-Type: application/json" \
  -d '{"requireFourEyesApproval": true}' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/governance/settings
```

Sample Response (`200 OK`):

```json
{
  "appId": "app_brand_dam",
  "requireFourEyesApproval": true,
  "updatedBy": "alice",
  "updatedAtUtc": "2026-12-08T14:28:00Z"
}
```

When enabled, direct calls to `POST .../versions/{version}/activate` return `409 Conflict` until disabled or approved by a second Admin.

### Step 1: Submit Approval Request (with Automatic What-If Impact)

```bash
curl -X POST \
  -b alice_cookies.txt \
  -H "Content-Type: application/json" \
  -d '{
    "reason": "Restrict archive mutations on production DAM",
    "includeReplayImpact": true,
    "replaySampleSize": 100
  }' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/policies/default/versions/3/approval-requests
```

Sample Response (`201 Created`):

```json
{
  "approvalId": "apr_7e4d1b82f9c1",
  "appId": "app_brand_dam",
  "policyId": "default",
  "targetVersion": 3,
  "status": "Pending",
  "requestedBy": "alice",
  "requestedAtUtc": "2026-12-08T14:12:00Z",
  "reason": "Restrict archive mutations on production DAM",
  "replayImpact": {
    "totalEvaluated": 42,
    "unchangedCount": 42,
    "allowToDenyCount": 0,
    "denyToAllowCount": 0
  }
}
```

### Step 2: Second Admin Approves & Auto-Activates

```bash
curl -X POST \
  -b bob_cookies.txt \
  -H "Content-Type: application/json" \
  -d '{
    "comment": "Impact verified — 0 regressions",
    "autoActivate": true
  }' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/approval-requests/apr_7e4d1b82f9c1/approve
```

Sample Response (`200 OK` — or `409 Conflict` if `alice` tries to approve her own request):

```json
{
  "approvalId": "apr_7e4d1b82f9c1",
  "status": "Approved",
  "requestedBy": "alice",
  "reviewedBy": "bob",
  "reviewedAtUtc": "2026-12-08T14:13:15Z",
  "reviewComment": "Impact verified — 0 regressions",
  "activationResult": {
    "appId": "app_brand_dam",
    "previousActiveVersion": 2,
    "activeVersion": 3,
    "actionType": "RollForward",
    "activatedBy": "bob"
  }
}
```

You can also list all tickets (`GET /api/v1/apps/{appId}/approval-requests`) or reject a ticket (`POST /api/v1/apps/{appId}/approval-requests/{approvalId}/reject`).

---

## 3. Tamper-Evident Audit Hash Chain & SIEM Export

Verify chronological SHA-256 chain integrity (with persisted checkpoint verification) and stream chained audit logs to Splunk, Datadog, Microsoft Sentinel, or S3.

### Verify Chain Integrity

```bash
curl -H "X-API-Key: $APP_API_KEY" \
  "https://sentinel.internal/api/v1/apps/app_brand_dam/audit-trail/verify?limit=500"
```

Sample Response (`200 OK`):

```json
{
  "appId": "app_brand_dam",
  "verified": true,
  "totalEventsChained": 128,
  "chainRootHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "previousCheckpointHash": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  "checkpointMatched": true,
  "verifiedAtUtc": "2026-12-08T14:15:00Z",
  "detail": "Verified 128 chronologically chained audit events."
}
```

### Export Chained NDJSON or CSV for SIEM Ingestion

```bash
# NDJSON (each line includes prevHash & recordHash)
curl -H "X-API-Key: $APP_API_KEY" \
  "https://sentinel.internal/api/v1/apps/app_brand_dam/audit-trail/export?format=ndjson&limit=1000" \
  -o audit-export.ndjson

# CSV for compliance auditors
curl -H "X-API-Key: $APP_API_KEY" \
  "https://sentinel.internal/api/v1/apps/app_brand_dam/audit-trail/export?format=csv&limit=1000" \
  -o audit-export.csv
```

Sample NDJSON line:

```json
{"eventId":"evt_1","timestampUtc":"2026-12-08T14:10:02Z","appId":"app_brand_dam","category":"PolicyEvaluation","eventType":"CheckCan","actorOrPrincipal":"User::\"alice\"","action":"View","resource":"Asset::\"hero-banner-q4\"","policyVersion":2,"outcome":"Allow","prevHash":"0000...0000","recordHash":"a91f...84c2"}
```

---

## 4. SCIM 2.0 Provisioning (Okta, Entra ID, Ping)

Synchronize enterprise users and groups directly into Sentinel's PIP entity graph and role grants in real time (`0 ms` stale window).

### Provision a User (`POST /scim/v2/Users`)

```bash
curl -X POST \
  -H "X-API-Key: $SCIM_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "userName": "carol",
    "displayName": "Carol Chen",
    "active": true,
    "emails": [{ "value": "carol@acme.io", "primary": true }],
    "department": "Brand"
  }' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/scim/v2/Users
```

Sample Response (`201 Created`):

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "id": "carol",
  "userName": "carol",
  "displayName": "Carol Chen",
  "active": true,
  "emails": [{ "value": "carol@acme.io", "type": "work", "primary": true }],
  "department": "Brand"
}
```

### Sync Group Membership → Sentinel Role Grants (`POST` & `PATCH /scim/v2/Groups`)

```bash
# Grant "Viewer" role to carol via SCIM Group creation
curl -X POST \
  -H "X-API-Key: $SCIM_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "displayName": "Viewer",
    "members": [{ "value": "carol", "display": "Carol Chen" }]
  }' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/scim/v2/Groups

# Revoke "Viewer" role in real time via SCIM PATCH
curl -X PATCH \
  -H "X-API-Key: $SCIM_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "operations": [
      { "op": "remove", "path": "members", "value": [{ "value": "carol" }] }
    ]
  }' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/scim/v2/Groups/Viewer

# Deprovision user (marks inactive & revokes ALL active role grants)
curl -X DELETE \
  -H "X-API-Key: $SCIM_API_KEY" \
  https://sentinel.internal/api/v1/apps/app_brand_dam/scim/v2/Users/carol
```
