---
id: data-sources
title: Data Sources & Extraction DSL
sidebar_label: Data Sources
---

# Data Sources & Extraction DSL

In `sentinel-proxy`, every Sentinel authorization input — `app_id`, `tenant_id`, `principal.{type, id, roles, attributes}`, `action`, `resource.{type, id, parents, attributes}`, and `context` — is populated using the **same composable YAML extractor DSL**.

## Shorthand vs. Fallback Chain Syntax

Every field accepts either a **single shorthand source** or a **full spec** with ordered fallback `sources` (first non-empty match wins), `transforms`, `required`, and `on_missing_status`:

```yaml
# Shorthand (single source):
id: { path_param: asset_id }

# Full spec (fallback chain + transforms + status code):
id:
  sources:
    - jwt_claim: sub
      verifier: corp_oidc
    - header: X-User-Id
    - query: user
    - env: FALLBACK_SERVICE_USER
  transforms:
    - trim
    - strip_prefix: "usr_"
  required: true
  on_missing_status: 401
```

---

## All 12 Supported Data Sources

### 1. `literal` — Static Constant
Assigns a fixed value (most commonly used for `principal.type`, `resource.type`, or fixed `action` names).

```yaml
principal:
  type: { literal: "User" }
action: { literal: "EditMetadata" }
```

### 2. `env` — Process Environment Variable
Reads a value from a container/process environment variable. If unset or empty, evaluates as missing (triggering the next fallback source or `required` check).

```yaml
defaults:
  tenant_id:
    sources:
      - header: X-Tenant-Id
      - env: DEFAULT_TENANT_ID
    required: false

  principal:
    roles:
      sources:
        - env: SERVICE_DEFAULT_ROLES
      transforms: [{ split: "," }, trim]
```

:::note Config Interpolation vs. `env` Source
You can also interpolate uppercase environment variables anywhere in the YAML file at load time using `${VAR}` or `${VAR:-default}` (e.g. `api_key: "${SENTINEL_API_KEY}"`). Use `{ env: VAR }` when you want the variable to participate in extractor fallback chains or transforms.
:::

### 3. `path_param` — URL Path Parameter
Extracts a named `{param}` captured from the matched route's URL pattern.

```yaml
routes:
  - name: project_document
    methods: [GET, PUT]
    path: "/api/v1/projects/{project_id}/docs/{doc_id}"
    resource:
      type: { literal: "Document" }
      id: { path_param: doc_id }
      parents:
        - type: { literal: "Project" }
          id: { path_param: project_id }
```

### 4. `query` — URL Query Parameter
Extracts a decoded query string parameter (e.g. `/api/v1/assets/42?tenant=acme&region=eu-west`).

```yaml
tenant_id: { query: tenant }
resource:
  attributes:
    region: { query: region }
```

### 5. `header` — HTTP Request Header
Case-insensitive HTTP header lookup.

```yaml
principal:
  id: { header: X-User-Id }
  roles:
    sources:
      - header: X-User-Roles
    transforms: [{ split: "," }, trim]
```

### 6. `cookie` — HTTP Cookie Value
Parses the incoming `Cookie` header and extracts a specific cookie by name.

```yaml
principal:
  id:
    sources:
      - cookie: session_user
    transforms:
      - regex_extract: { pattern: "^uid:([a-z0-9_-]+)$", group: 1 }
    on_missing_status: 401
```

### 7. `jwt_claim` — JWT Claim (with JWKS Verification)
Extracts a claim (supporting nested dot-paths like `realm_access.roles` or `org.id`) from a JWT in `Authorization: Bearer <token>` or a custom header/cookie. Signature verification is performed once per request and cached across all claim extractions on that request.

```yaml
jwt_verifiers:
  corp_oidc:
    issuer: "https://idp.example.com/realms/prod"
    audience: "my-api"
    jwks_uri: "https://idp.example.com/realms/prod/protocol/openid-connect/certs"
    verify_signature: true        # cryptographic JWKS verification (default)
    jwks_refresh_seconds: 300
    source:
      header: "Authorization"
      strip_prefix: "Bearer "

defaults:
  principal:
    type: { literal: "User" }
    id:
      jwt_claim: sub
      verifier: corp_oidc
    roles:
      jwt_claim: realm_access.roles
      verifier: corp_oidc
    attributes:
      department:
        jwt_claim: department
        verifier: corp_oidc
```

:::info Strict JWT & JWKS Enforcement
When `verify_signature: true` (the default):
- **Asymmetric algorithm allowlist**: Only `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, and `EdDSA` are accepted (`HS256`/`HS384`/`HS512` and `none` are rejected), and `header.alg` must match the JWK's `alg` when declared.
- **Expiration & Not-Before**: Both `exp` and `nbf` claims are strictly validated.
- **HTTPS-only JWKS & no redirects**: `jwks_uri` must use `https://` (set `allow_insecure_http: true` only for local development), and HTTP redirects are disabled on JWKS fetches to mitigate SSRF.
:::

:::warning Trusted Gateway Mode (`verify_signature: false`)
Only set `verify_signature: false` if an upstream API Gateway or Ingress Controller has **already cryptographically verified** the JWT and stripped untrusted `Authorization` headers.
:::

### 8. `body_json` — JSON Request Body (JSONPath or JSON Pointer)
Extracts scalar values, objects, or arrays from `application/json` request bodies.
- Expressions starting with `$` are evaluated as **JSONPath** (e.g. `$.folderId`, `$.metadata.classification`, `$.assetIds[*]`).
- Expressions starting with `/` are evaluated as **RFC 6901 JSON Pointer** (e.g. `/items/0/folderId`).

```yaml
routes:
  - name: create_asset
    methods: [POST]
    path: "/api/v1/assets"
    action: { literal: "UploadVersion" }
    resource:
      type: { literal: "Folder" }
      id: { body_json: "$.folderId" }
      attributes:
        classification: { body_json: "$.metadata.classification" }
```

:::tip Zero-Copy Streaming vs. Body Buffering
At startup, `sentinel-proxy` inspects every route. Routes that do **not** reference `body_json` or `body_form` stream the request body directly to your upstream app with **zero buffering**. Routes that inspect the body buffer up to `server.max_body_bytes` (returning `413 Payload Too Large` if exceeded) and replay the exact untouched bytes to your app on `ALLOW`.
:::

### 9. `body_form` — URL-Encoded Form Body
Extracts a field from `application/x-www-form-urlencoded` request bodies (e.g. `doc_id=inv-42&amount=500`).

```yaml
routes:
  - name: legacy_form_submit
    methods: [POST]
    path: "/invoices/approve"
    action: { literal: "Approve" }
    resource:
      type: { literal: "Invoice" }
      id: { body_form: invoice_id }
```

### 10. `method_map` — HTTP Method to Cedar Action Map
Maps the incoming HTTP verb (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, or `*` fallback) to a Sentinel Cedar action name.

```yaml
action:
  method_map:
    GET: "View"
    HEAD: "View"
    POST: "UploadVersion"
    PUT: "EditMetadata"
    PATCH: "EditMetadata"
    DELETE: "Delete"
```

### 11. `request_meta` — Built-In HTTP Request Metadata
Extracts built-in metadata from the incoming HTTP connection:
- `client_ip` (uses TCP peer IP by default; respects leftmost `X-Forwarded-For` IP only when `server.trust_forwarded_headers: true`)
- `method`
- `path`
- `host`
- `user_agent`

```yaml
# Only include context keys declared in your app's Cedar schema!
context:
  ip: { request_meta: client_ip }
  http_method: { request_meta: method }
```

### 12. `template` — Composed Multi-Source String
Combines multiple extracted values into a single string using `${var}` or `{{var}}` placeholders. If any referenced variable is missing, the template evaluates as missing.

```yaml
resource:
  type: { literal: "Invoice" }
  id:
    template: "${tenant}:${invoice}"
    vars:
      tenant: { query: tenant }
      invoice: { body_form: invoice_id }
```

---

## Bulk Authorization (`batch` / `CheckCanBatch`)

For endpoints that operate on multiple resources in a single HTTP request (such as bulk delete or batch export), use a `batch` block. `sentinel-proxy` extracts the array of IDs and calls Sentinel's `AuthzDataPlane.CheckCanBatch`:

```yaml
routes:
  - name: asset_bulk_delete
    methods: [POST]
    path: "/api/v1/assets/bulk-delete"
    batch:
      items_from: { body_json: "$.assetIds[*]" }
      require: all                # "all" (every item must pass) | "any" (at least one passes)
      action: { literal: "Delete" }
      resource_type: { literal: "Asset" }
```
