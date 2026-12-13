---
id: enterprise-suite
title: Enterprise Suite (Compliance, Governance & GitOps)
sidebar_label: Enterprise Suite (EE)
---

# Enterprise Suite: Compliance, Governance & GitOps Workflows

:::warning Enterprise Edition (BSL 1.1 → GPLv2 after 4 years)
All seven capabilities on this page live exclusively under `ee/Platform.Authz.Enterprise` and are licensed under **Business Source License 1.1 (BSL 1.1)** with a maximum **4-year vesting period**, after which each release automatically converts to **GNU General Public License v2.0 (GPL-2.0)** (see `ee/LICENSE-ENTERPRISE.txt`).

- **Sentinel OSS (`-p:SentinelEdition=oss` and all public Docker Hub images `narioinc89/*`)**: The `ee/` directory is never compiled into OSS binaries. The **Enterprise Suite** tab is automatically hidden in the Admin Console, and all `/api/v1/apps/{appId}/enterprise/*` endpoints return **`404 Not Found`**.
- **Sentinel Enterprise (`-p:SentinelEdition=ee`)**: Features are enabled via offline HMAC-SHA256 signed license keys (`Enterprise:LicenseKey`) or evaluation mode. Expired or tampered licenses fail closed with **`402 Payment Required`**.
:::

The **Enterprise Suite** tab inside each Application (`Applications` → select app → **Enterprise Suite**) brings together seven compliance, risk, and delivery workflows designed for regulated enterprises (FinTech, Healthcare, SaaS, and SOC2/ISO-27001 teams).

```mermaid
flowchart LR
    Dev["App Developers"] -->|"Policy Assertions &\nStatic Analysis"| Tests["2. Policy Test Suites"]
    Dev -->|"Incident Ticket +\nJustification"| BG["6. JIT Break-Glass\n(4-Eyes Approved)"]
    Git["GitOps Repo"] -->|"Sign & Verify\nHMAC-SHA256"| Sign["5. Signed Bundles"]
    Tests --> Promo["7. Env Promotion\n(Dev -> Staging -> Prod)"]
    Sign --> Promo
    Promo -->|"Hot-Swap PDP"| PDP["Sentinel PDP"]
    BG -->|"Zero-Drift Expiring\nJIT Role Grant"| PDP
    PDP -->|"audit_decisions"| Blast["4. Blast-Radius &\nLeast-Privilege"]
    Admin["Security / Compliance"] -->|"Certify / Revoke\n+ CSV Evidence"| Rev["1. Access Reviews"]
    Promo -->|"HMAC-Signed Events"| SIEM["3. SIEM Webhooks\n(Splunk/Datadog/Slack)"]
    BG -->|"HMAC-Signed Events"| SIEM
```

---

## 1. Self-Service JIT Break-Glass Elevation

Feature flag: `jit-break-glass`

Instead of leaving standing `Admin` or `Publisher` roles permanently assigned, developers submit time-boxed **Break-Glass Elevation Requests** tied to an incident/change ticket (e.g., `INC-4821`). A **second administrator** must approve the request (4-Eyes separation of duties is strictly enforced — self-approval is blocked with `409 Conflict`). Upon approval, Sentinel automatically grants a **zero-drift expiring JIT role** that takes effect immediately and expires at the exact millisecond `expiresAtUtc` passes.

![Enterprise Suite — JIT Break-Glass Elevation](/img/console/09-ee-jit-break-glass.png)

### How to Use in the Console
1. Open **Enterprise Suite → JIT Break-Glass**.
2. Enter the target **Principal ID**, **Role ID**, **Duration (1–1440 minutes)**, **Ticket ID**, and **Justification**, then click **Submit Break-Glass Request**.
3. A second Org Admin clicks **Approve** (issuing the real expiring JIT grant and firing a `BreakGlassApproved` SIEM webhook) or **Reject**.

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/v1/apps/{appId}/enterprise/break-glass` | Submit a new break-glass elevation request (`201 Created`). |
| `GET` | `/api/v1/apps/{appId}/enterprise/break-glass` | List all pending, approved, and rejected requests for the app. |
| `POST` | `/api/v1/apps/{appId}/enterprise/break-glass/{requestId}/approve` | Second-admin approval (`409 Conflict` on self-approval); issues expiring JIT role. |
| `POST` | `/api/v1/apps/{appId}/enterprise/break-glass/{requestId}/reject` | Reject a pending break-glass request. |

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_brand_dam/enterprise/break-glass \
  -H "Content-Type: application/json" \
  -d '{
    "principalId": "bob",
    "roleId": "Publisher",
    "durationMinutes": 30,
    "ticketId": "INC-4821",
    "justification": "Emergency Q4 campaign hero banner hotfix"
  }'
```

---

## 2. Policy Guardrails & Pre-Activation Test Suites

Feature flag: `policy-test-suites`

Prevent policy regressions before they ever reach production by attaching executable **Cedar Assertion Test Suites** to any policy profile. Running the suite evaluates every assertion against a candidate policy version using Sentinel's real Cedar engine AND runs **Static Analysis** to catch:
- `WILDCARD_PERMIT_ALL` (`High`) — unconditional `permit (principal, action, resource);`
- `WILDCARD_FORBID_ALL` (`High`) — unconditional `forbid (principal, action, resource);` shadowing every permit
- `DUPLICATE_POLICY_ID` (`Medium`) — duplicate `@id(...)` annotations causing ambiguous audit attribution

![Enterprise Suite — Policy Tests & Guardrails](/img/console/10-ee-policy-tests-guardrails.png)

### How to Use in the Console
1. Open **Enterprise Suite → Policy Tests & Guardrails**.
2. Define assertion cases (Principal, Role, Action, Resource Type/ID, and **Expected Allowed** vs **Expected Deny**) and click **Save Assertion**.
3. Click **Run Suite (vN)** to view per-case pass/fail outcomes alongside static analysis findings.

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `PUT` | `/api/v1/apps/{appId}/enterprise/policies/{policyId}/test-suite` | Save/update assertion cases and `blockActivationOnFailure` guardrail. |
| `GET` | `/api/v1/apps/{appId}/enterprise/policies/{policyId}/test-suite` | Retrieve the configured test suite. |
| `POST` | `/api/v1/apps/{appId}/enterprise/policies/{policyId}/versions/{version}/run-tests` | Execute all assertions + static analysis against a specific policy version. |

---

## 3. Access Reviews & Recertification Campaigns

Feature flag: `access-reviews`

Satisfy SOC2, ISO-27001, and SOX periodic access review controls directly inside Sentinel. Starting a campaign snapshots all active **Role Grants** (and optionally active **App API Keys**) into review items. When a reviewer clicks **Revoke**, Sentinel immediately revokes the real underlying role grant or API key — and you can export a signed **CSV compliance evidence packet** for auditors.

![Enterprise Suite — Access Reviews & Recertification](/img/console/11-ee-access-reviews.png)

### How to Use in the Console
1. Open **Enterprise Suite → Access Reviews**.
2. Enter a campaign name (e.g., `Q4 SOC2 Access Recertification`) and click **Start Recertification Campaign**.
3. For each item, click **Certify** or **Revoke** (real revocation executes immediately). Once all items are decided, the campaign transitions to `Completed`.

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/v1/apps/{appId}/enterprise/access-reviews` | Snapshot active role grants & API keys into a new campaign (`201 Created`). |
| `GET` | `/api/v1/apps/{appId}/enterprise/access-reviews` | List all recertification campaigns and item statuses. |
| `POST` | `/api/v1/apps/{appId}/enterprise/access-reviews/{campaignId}/items/{itemId}/decision` | Record `Certify` or `Revoke` (executes real revocation on `Revoke`). |
| `GET` | `/api/v1/apps/{appId}/enterprise/access-reviews/{campaignId}/export` | Download compliance evidence as `text/csv`. |

---

## 4. Blast-Radius & Least-Privilege Analytics

Feature flag: `blast-radius-analytics`

Understand your actual authorization posture by correlating active grants against real `audit_decisions` telemetry:
- **Principal Blast-Radius Explorer**: Given any `principalId`, view all active roles, permanent vs. temporary grant counts, observed Allow/Deny decisions, touched actions & resources, and **unused roles**.
- **90-Day Least-Privilege Report**: Identifies every active role grant with zero observed `Allow` decisions over the lookback window (configurable `1–365` days) with actionable recommendations to revoke or convert to JIT.

![Enterprise Suite — Blast Radius & Least-Privilege Analytics](/img/console/12-ee-blast-radius-least-privilege.png)

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/apps/{appId}/enterprise/analytics/blast-radius/{principalId}` | Compute blast radius & unused roles for a specific principal. |
| `GET` | `/api/v1/apps/{appId}/enterprise/analytics/least-privilege?lookbackDays=90` | Generate unused-grant least-privilege recommendations across the app. |

---

## 5. GitOps Signed Policy Bundles & Environment Promotion Pipelines

Feature flags: `gitops-signed-bundles`, `env-promotion-pipelines`

Enforce cryptographic provenance and progressive delivery (`Dev → Staging → Prod`) for Cedar policy bundles:
- **GitOps Signed Bundles**: Record Git repository/branch provenance and sign immutable policy versions with **HMAC-SHA256 attestations** bound to `(appId, policyId, version, checksumSha256, gitCommitSha, keyId)`. Verification confirms both signature validity and that the bundle checksum matches the currently stored version.
- **Environment Promotion Pipelines**: Configure per-stage gates (`dev`, `staging`, `prod`) enforcing:
  1. `requireTestSuitePass` — all Cedar assertion tests must pass
  2. `requireSignedBundle` — valid cryptographic signature attestation required
  3. `requireZeroReplayRegressions` — `0` historical `Allow → Deny` regressions
  4. `requireSecondApprover` — distinct co-approver required (4-Eyes)

  If any gate fails, promotion is blocked with **`422 Unprocessable Entity`** and detailed per-gate diagnostics. When all gates pass, Sentinel activates the version and records a full promotion audit entry.

![Enterprise Suite — GitOps Signed Bundles & Environment Promotions](/img/console/13-ee-gitops-promotions.png)

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `PUT` / `GET` | `/api/v1/apps/{appId}/enterprise/gitops/config` | Configure or inspect GitOps repo, branch, and signed-bundle requirement. |
| `POST` | `/api/v1/apps/{appId}/enterprise/policies/{policyId}/versions/{version}/sign` | Generate and store a cryptographic signature attestation for a version. |
| `GET` | `/api/v1/apps/{appId}/enterprise/policies/{policyId}/versions/{version}/verify-signature` | Verify bundle signature and checksum integrity. |
| `PUT` / `GET` | `/api/v1/apps/{appId}/enterprise/promotions/pipeline` | Configure or inspect `Dev → Staging → Prod` stage gates. |
| `POST` | `/api/v1/apps/{appId}/enterprise/promotions/execute` | Evaluate all target-stage gates and promote (`200 OK` or `422` if blocked). |
| `GET` | `/api/v1/apps/{appId}/enterprise/promotions/history` | List historical promotion attempts and gate check results. |

---

## 6. Real-Time SIEM & Webhook Streaming

Feature flag: `siem-webhooks`

Stream high-signal authorization governance events (`PolicyActivated`, `BreakGlassApproved`, `AccessReviewRevoked`, `ForbidAlert`) in real time to **Splunk HEC**, **Datadog**, **Slack**, **PagerDuty**, or any **Generic HTTPS Webhook**. Every delivery is signed with **`X-Sentinel-Signature-256: sha256=<hmac>`** and recorded in the delivery log. Non-HTTPS URLs are rejected (`422`) to prevent SSRF/plaintext leaks (`simulate://` is supported for dry-run verification).

![Enterprise Suite — Real-Time SIEM & Webhook Streaming](/img/console/14-ee-siem-webhooks.png)

### REST API
| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/v1/apps/{appId}/enterprise/webhooks` | Register an HTTPS (or `simulate://`) SIEM/webhook sink (`201 Created`). |
| `GET` | `/api/v1/apps/{appId}/enterprise/webhooks` | List configured sinks (signing secrets are never returned). |
| `POST` | `/api/v1/apps/{appId}/enterprise/webhooks/{sinkId}/test` | Sign and fire a test event, returning the delivery record. |
| `GET` | `/api/v1/apps/{appId}/enterprise/webhooks/deliveries` | View the 50 most recent signed webhook deliveries. |
| `DELETE` | `/api/v1/apps/{appId}/enterprise/webhooks/{sinkId}` | Remove a webhook sink (`204 No Content`). |
