---
id: b2b-legacy-erp-gateway
title: "Use Case 3: Legacy Cookie & Form-Based B2B ERP Gateway"
sidebar_label: "3. Legacy Cookie & Form ERP"
---

# Use Case 3: Legacy Cookie & Form-Based B2B ERP Gateway

## Scenario

An enterprise is modernizing authorization for a 10-year-old B2B ERP web application **without modifying a single line of legacy code**:
- Users authenticate via a legacy HTTP **Cookie** (`erp_session=uid:jdoe@corp.local`) instead of OIDC JWTs.
- Approval forms submit **`application/x-www-form-urlencoded`** payloads (`invoice_id=INV-8841&cost_center=EMEA-FIN`).
- Resource IDs in Sentinel are namespaced by tenant + invoice (`acme:INV-8841`), built dynamically using **`template`** combining `?tenant=` query param (with `env` fallback `ERP_DEFAULT_TENANT`) and `body_form: invoice_id`.
- The environment only exposes Sentinel's **HTTP** PDP port (`:8082`), so `transport: http` is used along with a 10-second TTL decision **cache** to accelerate repetitive read-only ledger views.

## Complete `sentinel-proxy.yaml`

```yaml
version: "1"

server:
  listen_addr: "0.0.0.0:8000"
  admin_listen_addr: "127.0.0.1:9090"
  max_body_bytes: 262144                # 256 KiB for form posts

upstream:
  # Docker Compose / VM reverse proxy pointing to legacy ERP server
  url: "${LEGACY_ERP_URL:-http://legacy-erp:8080}"
  strip_client_headers:
    - "X-Sentinel-*"
  inject_headers:
    decision: "X-Sentinel-Decision"
    principal_id: "X-Sentinel-Principal-Id"

sentinel:
  transport: http                       # HTTP fallback when gRPC port isn't exposed
  endpoint: "${SENTINEL_PDP_HTTP_ENDPOINT:-http://sentinel-pdp:8082}"
  api_key: "${SENTINEL_API_KEY}"
  timeout_ms: 800
  on_pdp_error: deny
  enforcement_mode: enforce
  cache:
    enabled: true                       # Short TTL cache for repetitive ERP reads
    ttl_seconds: 10
    max_entries: 5000

defaults:
  app_id: { env: ERP_SENTINEL_APP_ID }  # Reads app_id directly from environment variable
  tenant_id:
    sources:
      - query: tenant
      - header: X-Erp-Tenant
      - env: ERP_DEFAULT_TENANT
    transforms: [trim, lowercase]
    required: false

  principal:
    type: { literal: "ErpUser" }
    id:
      sources:
        - cookie: erp_session
      transforms:
        - regex_extract: { pattern: "^uid:([^;]+)$", group: 1 }
        - strip_suffix: "@corp.local"
        - lowercase
      on_missing_status: 401
    roles:
      sources:
        - header: X-Erp-Roles
        - env: ERP_DEFAULT_ROLES
      transforms: [{ split: "," }, trim]
      required: false

routes:
  # 1. Static assets & login page bypass
  - name: static_and_login
    methods: [GET, POST]
    paths: ["/login", "/logout", "/static/*", "/healthz"]
    authz: bypass

  # 2. Read-only ledger pages (zero body buffering + cached decisions)
  - name: ledger_view
    methods: [GET]
    path: "/erp/ledgers/{ledger_id}"
    action: { literal: "ViewLedger" }
    resource:
      type: { literal: "Ledger" }
      id: { path_param: ledger_id }

  # 3. Legacy HTML form POST — builds composite resource ID from query/env + form body
  - name: invoice_approve_form
    methods: [POST]
    path: "/erp/invoices/approve"
    action: { literal: "ApproveInvoice" }
    resource:
      type: { literal: "Invoice" }
      id:
        template: "${tenant}:${invoice}"
        vars:
          tenant:
            sources:
              - query: tenant
              - env: ERP_DEFAULT_TENANT
            transforms: [trim, lowercase]
          invoice:
            sources:
              - body_form: invoice_id
            transforms: [trim, uppercase]
      attributes:
        costCenter: { body_form: cost_center }

  # 4. Fail-closed catch-all
  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

## Matching Sentinel Cedar Policy (`app_legacy_erp`)

```cedar
@id("finance-viewer-ledgers")
permit (
  principal in ErpApp::Role::"FinanceViewer",
  action == ErpApp::Action::"ViewLedger",
  resource is ErpApp::Ledger
);

@id("finance-approver-invoices")
permit (
  principal in ErpApp::Role::"FinanceApprover",
  action == ErpApp::Action::"ApproveInvoice",
  resource is ErpApp::Invoice
)
when {
  resource.costCenter == "EMEA-FIN"
};
```

## Dry-Run Locally Without Starting Sentinel

You can verify the cookie regex extraction, `body_form` parsing, and `template` composition locally with `sentinel-proxy test`:

```bash
ERP_SENTINEL_APP_ID=app_legacy_erp ERP_DEFAULT_TENANT=acme \
sentinel-proxy test -c erp-proxy.yaml \
  -X POST \
  -p "/erp/invoices/approve" \
  -H "Cookie: erp_session=uid:jdoe@corp.local" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "invoice_id=inv-8841&cost_center=EMEA-FIN"
```

Expected output:
```json
{
  "authz_mode": "enforce",
  "matched_route": "invoice_approve_form",
  "plan": {
    "action": "ApproveInvoice",
    "app_id": "app_legacy_erp",
    "plan": "single",
    "principal": {
      "id": "jdoe",
      "type": "ErpUser"
    },
    "resource": {
      "attributes": {
        "costCenter": "EMEA-FIN"
      },
      "id": "acme:INV-8841",
      "type": "Invoice"
    },
    "tenant_id": "acme"
  }
}
```
