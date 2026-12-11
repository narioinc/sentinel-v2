---
id: org-audit-trail
title: Organization Audit Trail Explorer & Compliance Exports
sidebar_label: Org Audit Trail
---

# Organization Audit Trail Explorer & Compliance Exports

:::info Edition Availability
- **Sentinel OSS**: Organization Audit Trail Explorer & live filtering.
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: Tamper-evident **SHA-256 Audit Hash Chain verification** and **NDJSON / CSV SIEM compliance exports**.
:::

Click **Audit Trail** in the top navigation bar (`Admin` role) to inspect every authorization evaluation, policy publication, activation/rollback, and permanent or temporary JIT role grant across all applications owned by your organization.

![Organization-Scoped Audit Trail Explorer](/img/console/07-org-audit-trail.png)

---

## How End Users Investigate Decisions & Changes

1. **Strict Multi-Org Isolation**:
   - The Org Audit Trail calls `GET /api/v1/org/audit-trail` and automatically scopes results exclusively to applications owned by your organization. Cross-org queries are rejected with `403 Forbidden`.
2. **Summary KPI Ribbon**:
   - Displays total matching events, Policy Changes, Policy Evaluations (`Allow` vs. `Deny` breakdown), Role Grants, and **Average Evaluation Latency (ms)**.
3. **Multi-Dimensional Filtering**:
   - **Application**: Narrow down to a specific app (e.g. `app_brand_dam`) or view all org apps together.
   - **Sub-Tenant**: Filter by a specific customer `tenantId` (e.g. `acme_corp`).
   - **Category**: Filter by `PolicyEvaluation` (runtime `/can` checks), `PolicyChange` (publish/activate/rollback), or `RoleGrant` (permanent & temporary JIT grants).
   - **Outcome**: Quickly isolate `Deny` events during troubleshooting or security investigations.
   - **Free-Text Search**: Search by principal ID (`alice`), resource ID (`hero-banner-q4`), action (`Delete`), or determining policy ID (`forbid-archived-mutations`).
4. **Tamper-Evident Verification & SIEM Export**:
   - For compliance audits (SOC 2, HIPAA, ISO 27001), pair the visual Audit Trail Explorer with the SHA-256 hash-chain verification (`GET /api/v1/apps/{appId}/audit-trail/verify`) and streaming SIEM export (`GET /api/v1/apps/{appId}/audit-trail/export?format=ndjson|csv`) documented in [Governance, SIEM & SCIM 2.0](/administrators/operations/ops-governance-siem-scim).
