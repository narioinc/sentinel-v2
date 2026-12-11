---
id: ops-audit-trail-api
title: Unified Audit Trail API & SIEM
---

# Unified Audit Trail API & SIEM Integration

:::info Edition Availability
- **Sentinel OSS**: Unified Audit Trail capture & query APIs (`GET /api/v1/admin/audit-trail`, `GET /api/v1/apps/{appId}/audit-trail`).
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: Tamper-evident **SHA-256 Audit Hash Chain verification** (`/audit-trail/verify`) and signed **NDJSON / CSV SIEM export** (`/audit-trail/export`).
:::

Sentinel v2 captures every **policy lifecycle mutation**, **authorization evaluation decision**, and **role grant** in a unified queryable audit stream designed for compliance reporting and SIEM ingestion.

## Endpoints

| Endpoint | Auth Policy | Scope |
| --- | --- | --- |
| `GET /api/v1/admin/audit-trail` | `PlatformAdminOnly` | Cross-application global audit trail (all apps or filtered by `appId`). |
| `GET /api/v1/apps/{appId}/audit-trail` | App-scoped (`AppScopeEndpointFilter`) | Single-application audit trail. |

### Supported Query Parameters

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `appId` | `string?` | `null` | *(Global endpoint only)* Filter events to a single registered application. |
| `tenantId` | `string?` | `null` | Filter evaluation and role grant events to a specific app sub-tenant. |
| `category` | `string?` | `"All"` | Filter by `All`, `PolicyChange`, `PolicyEvaluation`, or `RoleGrant`. |
| `outcome` | `string?` | `"All"` | Filter by `All`, `Allow`, `Deny`, `Success`, or `Revoked`. |
| `search` | `string?` | `null` | Case-insensitive substring search across actor, principal, action, resource, tenant, policy ID, and summary. |
| `limit` | `int` | `200` | Maximum events returned (`1`–`1000`, ordered newest first). |

---

## Response Contract (`AuditTrailResponseDto`)

```json
{
  "summary": {
    "totalEvents": 12,
    "policyChangeCount": 4,
    "policyEvaluationCount": 4,
    "roleGrantCount": 4,
    "allowedEvaluations": 3,
    "deniedEvaluations": 1,
    "avgEvaluationDurationMs": 0.428
  },
  "events": [
    {
      "eventId": "eval-42",
      "timestampUtc": "2026-11-29T04:12:08.112Z",
      "appId": "app_brand_dam",
      "tenantId": "tenant_bigbank",
      "policyId": "enterprise-readonly",
      "category": "PolicyEvaluation",
      "eventType": "Evaluate",
      "actorOrPrincipal": "BrandDamApp::User::\"alice\"",
      "action": "EditMetadata",
      "resource": "BrandDamApp::Asset::\"hero-banner-q4\"",
      "policyVersion": 1,
      "outcome": "Deny",
      "summary": "BrandDamApp::User::\"alice\" → EditMetadata on BrandDamApp::Asset::\"hero-banner-q4\" [tenant:tenant_bigbank] (DENY)",
      "determiningPolicies": [],
      "durationMs": 0.391
    }
  ]
}
```

---

## Non-Blocking Pipeline Architecture

1. **Zero Hot-Path DB Overhead**: `CedarAuthorizationEngine` enqueues `AuditDecisionRecord` structs into a bounded in-memory `ChannelAuditSink` (`System.Threading.Channels`) on every `/can`, `/permissions`, non-draft `/explain`, and fail-closed tenant denial.
2. **Batched PostgreSQL Writes**: `AuditFlushWorker` drains records in batches into `audit_decisions` (indexed on `(app_id, timestamp_utc DESC)`).
3. **SIEM Export**: Security teams can either poll `GET /api/v1/admin/audit-trail` on a schedule, stream `audit_decisions` via PostgreSQL CDC (Debezium), or forward structured JSON logs from stdout.
