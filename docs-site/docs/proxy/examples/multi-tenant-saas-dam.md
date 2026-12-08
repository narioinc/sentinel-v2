---
id: multi-tenant-saas-dam
title: "Use Case 1: Multi-Tenant SaaS Digital Asset Management (DAM)"
sidebar_label: "1. Multi-Tenant SaaS DAM"
---

# Use Case 1: Multi-Tenant SaaS Digital Asset Management (DAM)

## Scenario

A multi-tenant B2B SaaS platform exposes a Digital Asset Management REST API (`/api/v1/assets/...`) where enterprise customers organize brand assets inside folders:
- End users authenticate with an **OIDC JWT** (`Authorization: Bearer <token>`) issued by Keycloak/Okta/Auth0, verified cryptographically via **JWKS**.
- Sub-tenant context (`tenant_id`) comes from the JWT `tenant_id` claim, with fallbacks to `X-Tenant-Id`, `?tenant=`, or a `DEFAULT_TENANT_ID` environment variable.
- Standard asset CRUD maps HTTP verbs (`GET`, `PUT`, `DELETE`) directly to Cedar actions (`View`, `EditMetadata`, `Delete`).
- Creating an asset (`POST /api/v1/assets`) inspects the **JSON body** (`$.folderId` and `$.metadata.classification`) and replays the untouched payload to the app on `ALLOW`.
- Bulk deletion (`POST /api/v1/assets/bulk-delete`) uses Sentinel's **`CheckCanBatch`** and requires **every** asset ID in `$.assetIds[*]` to be authorized before forwarding.

## Complete `sentinel-proxy.yaml`

```yaml
version: "1"

server:
  listen_addr: "0.0.0.0:8000"
  admin_listen_addr: "127.0.0.1:9090"
  max_body_bytes: 2097152               # 2 MiB for JSON metadata payloads

upstream:
  port: 8080                            # K8s loopback sidecar -> http://127.0.0.1:8080
  strip_client_headers:
    - "X-Sentinel-*"
  inject_headers:
    decision: "X-Sentinel-Decision"
    policy_version: "X-Sentinel-Policy-Version"
    principal_id: "X-Sentinel-Principal-Id"
    tenant_id: "X-Sentinel-Tenant-Id"

sentinel:
  transport: grpc
  endpoint: "${SENTINEL_PDP_ENDPOINT:-http://sentinel-rbac-v3-pdp-grpc-headless.rbac-v3.svc.cluster.local:8081}"
  app_id: "${SENTINEL_APP_ID:-app_brand_dam}"
  api_key: "${SENTINEL_API_KEY}"
  timeout_ms: 500
  on_pdp_error: deny
  enforcement_mode: enforce

jwt_verifiers:
  saas_oidc:
    issuer: "${OIDC_ISSUER:-https://idp.acme-saas.io/realms/customers}"
    audience: "dam-api"
    jwks_uri: "${OIDC_JWKS_URI:-https://idp.acme-saas.io/realms/customers/protocol/openid-connect/certs}"
    verify_signature: true
    jwks_refresh_seconds: 300
    source:
      header: "Authorization"
      strip_prefix: "Bearer "

defaults:
  tenant_id:
    sources:
      - jwt_claim: tenant_id
        verifier: saas_oidc
      - header: X-Tenant-Id
      - query: tenant
      - env: DEFAULT_TENANT_ID
    transforms: [trim, lowercase]
    required: false

  principal:
    type: { literal: "User" }
    id:
      sources:
        - jwt_claim: sub
          verifier: saas_oidc
      transforms: [trim]
      on_missing_status: 401
    roles:
      sources:
        - jwt_claim: realm_access.roles
          verifier: saas_oidc
      required: false

routes:
  # 1. Health & public CDN previews — bypass PDP (zero body buffering)
  - name: health_and_public
    methods: [GET]
    paths: ["/healthz", "/readyz", "/public/*"]
    authz: bypass

  # 2. Single asset CRUD via URL path param + HTTP method map
  - name: asset_item
    methods: [GET, PUT, PATCH, DELETE]
    path: "/api/v1/assets/{asset_id}"
    action:
      method_map:
        GET: "View"
        PUT: "EditMetadata"
        PATCH: "EditMetadata"
        DELETE: "Delete"
    resource:
      type: { literal: "Asset" }
      id: { path_param: asset_id }

  # 3. Upload / create asset inside a Folder (extracted from JSON body)
  - name: asset_create
    methods: [POST]
    path: "/api/v1/assets"
    action: { literal: "UploadVersion" }
    resource:
      type: { literal: "Folder" }
      id: { body_json: "$.folderId" }
      attributes:
        classification: { body_json: "$.metadata.classification" }

  # 4. Bulk delete — every assetId in the array must be allowed via CheckCanBatch
  - name: asset_bulk_delete
    methods: [POST]
    path: "/api/v1/assets/bulk-delete"
    batch:
      items_from: { body_json: "$.assetIds[*]" }
      require: all
      action: { literal: "Delete" }
      resource_type: { literal: "Asset" }

  # 5. Fail-closed catch-all
  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

## Matching Sentinel Cedar Policy (`app_brand_dam`)

```cedar
@id("global-viewer-read")
permit (
  principal in BrandDamApp::Role::"Viewer",
  action in [BrandDamApp::Action::"View", BrandDamApp::Action::"Download"],
  resource
);

@id("editor-collaboration")
permit (
  principal in BrandDamApp::Role::"Editor",
  action in [
    BrandDamApp::Action::"View",
    BrandDamApp::Action::"EditMetadata",
    BrandDamApp::Action::"UploadVersion"
  ],
  resource
);

@id("global-publisher-all")
permit (
  principal in BrandDamApp::Role::"Publisher",
  action,
  resource
);

@id("owner-self-service")
permit (
  principal,
  action in [BrandDamApp::Action::"View", BrandDamApp::Action::"EditMetadata"],
  resource is BrandDamApp::Asset
)
when { resource.owner == principal };
```

## Example Requests

```bash
# View an asset as an authorized user (zero body buffering)
curl -H "Authorization: Bearer $USER_JWT" \
  https://dam.acme-saas.io/api/v1/assets/hero-banner-q4

# Bulk delete — blocked with 403 if ANY asset in the list is forbidden
curl -X POST \
  -H "Authorization: Bearer $PUBLISHER_JWT" \
  -H "Content-Type: application/json" \
  -d '{"assetIds":["hero-banner-q4","legal-embargo-01"]}' \
  https://dam.acme-saas.io/api/v1/assets/bulk-delete
```
