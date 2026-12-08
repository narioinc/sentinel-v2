---
id: ops-governance-siem-scim
title: 4-Eyes Policy Approval, Audit Hash Chain & SCIM 2.0
sidebar_label: Governance, SIEM & SCIM 2.0
---

# 4-Eyes Policy Approval, Audit Hash Chain & SCIM 2.0

Sentinel provides strictly additive, org-scoped enterprise governance, compliance, and identity provisioning APIs under `/api/v1/apps/{appId}` without any breaking changes to existing SDKs or activation flows.

## 1. "What-If" Historical Audit Replay

Before activating a newly published Cedar policy version, replay recent historical `PolicyEvaluation` audit events against the candidate version to detect regressions (`Allow → Deny`) or unintended privilege expansions (`Deny → Allow`):

```bash
curl -X POST \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"sampleSize": 100}' \
  https://sentinel.internal/api/v1/apps/app_brand_dam/policies/default/versions/3/replay
```

Response includes `totalEvaluated`, `unchangedCount`, `allowToDenyCount`, `denyToAllowCount`, and up to 100 concrete `diffs`.

## 2. 4-Eyes Policy Approval Workflow

Enforce **Separation of Duties** so the engineer who submits a policy promotion cannot approve it themselves (`409 Conflict` on self-approval):

```bash
# 1. Submit approval request (automatically attaches What-If replay impact)
POST /api/v1/apps/{appId}/policies/{policyId}/versions/{version}/approval-requests
{ "reason": "Restrict archive mutations", "includeReplayImpact": true }

# 2. List pending/historical approval requests
GET /api/v1/apps/{appId}/approval-requests

# 3. Second Admin approves (and optionally auto-activates the policy immediately)
POST /api/v1/apps/{appId}/approval-requests/{approvalId}/approve
{ "comment": "Impact verified — 0 regressions", "autoActivate": true }

# 4. Or reject with feedback
POST /api/v1/apps/{appId}/approval-requests/{approvalId}/reject
{ "comment": "Breaks Viewer read access on legacy folders" }
```

## 3. Tamper-Evident Audit Hash Chain & SIEM Export

Verify chronological SHA-256 chain integrity (with persisted checkpoint verification) and stream chained audit events to Splunk, Datadog, Microsoft Sentinel, or S3:

```bash
# Verify SHA-256 chain integrity & checkpoint match
GET /api/v1/apps/{appId}/audit-trail/verify?limit=500

# Export tamper-evident NDJSON (each line includes prevHash & recordHash)
GET /api/v1/apps/{appId}/audit-trail/export?format=ndjson&limit=1000

# Export CSV for compliance auditors
GET /api/v1/apps/{appId}/audit-trail/export?format=csv&limit=1000
```

## 4. SCIM 2.0 Provisioning (Okta, Entra ID, Ping)

Synchronize enterprise users and groups directly into Sentinel's PIP entity graph and role grants in real time (zero stale window):

| Endpoint | Method | Behavior |
|---|---|---|
| `/api/v1/apps/{appId}/scim/v2/Users` | `GET` / `POST` | List or provision SCIM 2.0 `User` resources into PIP. |
| `/api/v1/apps/{appId}/scim/v2/Users/{userId}` | `DELETE` | Mark user inactive and immediately revoke all active role grants. |
| `/api/v1/apps/{appId}/scim/v2/Groups` | `GET` / `POST` | List or provision `Role` entities and grant permanent roles to members. |
| `/api/v1/apps/{appId}/scim/v2/Groups/{groupName}` | `PATCH` | Handle SCIM `add` / `remove` member operations → grant/revoke Sentinel roles in real time. |
