---
id: cli-reference
title: CLI Reference
sidebar_label: CLI Reference
---

# `sentinel-proxy` CLI Reference

`sentinel-proxy` ships as a single self-contained Rust binary with four subcommands designed for **local development, CI/CD validation, IDE autocomplete, and production serving**.

You can invoke the CLI either directly (installed binary / `cargo run -- ...`) or via Docker without installing Rust:

```bash
# Local binary
sentinel-proxy <COMMAND> [OPTIONS]

# Via Docker image (no local toolchain needed)
docker run --rm -v $(pwd)/sentinel-proxy.yaml:/etc/sentinel/proxy.yaml:ro \
  narioinc89/sentinel-proxy:2.5.0 <COMMAND> [OPTIONS]
```

## Global Flags & Environment Variables

| Flag / Env Var | Default | Description |
|---|---|---|
| `-h`, `--help` | — | Print help for the root CLI or any subcommand. |
| `-V`, `--version` | — | Print the `sentinel-proxy` binary version. |
| `RUST_LOG` | `info` | Tracing log level filter (e.g. `debug`, `warn`, `sentinel_proxy=debug`). |
| `UPSTREAM_URL` | `http://127.0.0.1:8080` | Fallback upstream URL if `upstream.url` and `upstream.port` are omitted in YAML. |
| `UPSTREAM_PORT` | `8080` | Fallback local loopback port (`http://127.0.0.1:<port>`) if `upstream.url`/`port` are omitted. |

---

## 1. `serve` — Start the Sidecar Proxy

Loads and validates the YAML config, pre-compiles all routes, regexes, and JSONPaths, initializes optional OpenTelemetry OTLP tracing, starts automatic **zero-downtime hot-reload** (parent-directory watcher for Kubernetes `ConfigMap` symlink swaps + Unix `SIGHUP`), and starts both the **data-plane reverse proxy** (`server.listen_addr`, default `0.0.0.0:8000`) and the **admin server** (`server.admin_listen_addr`, default `127.0.0.1:9090` serving `/healthz`, `/readyz`, `/metrics`).

```bash
sentinel-proxy serve -c <CONFIG_PATH> [--no-hot-reload]
```

| Option | Short | Required | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | Yes | Path to the YAML configuration file. |
| `--no-hot-reload` | — | No | Disable automatic ConfigMap/file watcher and `SIGHUP` hot-reload. |

### Example

```bash
export SENTINEL_API_KEY="snt_live_..."
export SENTINEL_PDP_ENDPOINT="http://127.0.0.1:8081"

RUST_LOG=info sentinel-proxy serve -c sentinel-proxy.yaml
```

---

## 2. `validate` — Static Config Validation (CI/CD Ready)

Parses and performs deep static validation of your YAML configuration file **without starting any network listeners or connecting to Sentinel**. Exits with code `0` on success or non-zero with an exact error path on failure.

```bash
sentinel-proxy validate -c <CONFIG_PATH>
```

| Option | Short | Required | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | Yes | Path to the YAML configuration file to validate. |

### What `validate` Checks
- YAML syntax and `${ENV_VAR:-default}` interpolation.
- Schema version (`version: "1"`), valid `upstream` URL, valid `sentinel.endpoint` URL, and safe `sentinel.app_id` characters (`^[A-Za-z0-9._-]+$`).
- Unique route names, valid `matchit` path patterns (`/api/v1/assets/{id}`, `/public/*`), and at least one route configured.
- Every `jwt_claim` references a defined `jwt_verifiers.<name>`, and every `jwks_uri` uses `https://` (unless `allow_insecure_http: true`).
- Every `body_json` JSONPath expression and `regex_extract` pattern compiles cleanly.
- Every protected (`enforce` / `shadow`) route can resolve `app_id`, `principal.type`, `principal.id`, and either (`action` + `resource.type` + `resource.id`) or `batch`.

### Example Output

```bash
$ sentinel-proxy validate -c examples/sentinel-proxy.yaml
Configuration 'examples/sentinel-proxy.yaml' is valid (5 routes, transport=Grpc, upstream=http://127.0.0.1:8080)
```

---

## 3. `test` — Dry-Run Route Matching & Extraction

Simulates an incoming HTTP request against your YAML configuration locally **without needing a running Sentinel PDP or upstream application**. It matches the route, runs all extractors and transforms, and prints the exact JSON authorization plan (`single`, `batch`, `bypass`, or `deny`) that would be sent to Sentinel.

```bash
sentinel-proxy test -c <CONFIG_PATH> -p <PATH> [OPTIONS]
```

| Option | Short | Default | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | *(required)* | Path to the YAML configuration file. |
| `--path <PATH>` | `-p` | *(required)* | Request path plus optional query string (e.g. `/api/v1/assets/42?tenant=acme`). |
| `--method <METHOD>` | `-X` | `GET` | HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, etc.). |
| `--header <KEY: VALUE>` | `-H` | `[]` | Repeatable HTTP request header in `'Key: Value'` format. |
| `--body <BODY>` | `-d` | *(none)* | Optional raw request body (JSON or `application/x-www-form-urlencoded`). |
| `--client-ip <IP>` | — | `127.0.0.1` | Simulated client IP address for `request_meta: client_ip`. |

### Examples

#### Test JSON Body + Query + Header Extraction
```bash
sentinel-proxy test -c examples/sentinel-proxy.yaml \
  -X POST \
  -p "/api/v1/assets?tenant=acme" \
  -H "X-User-Id: alice" \
  -H "Content-Type: application/json" \
  -d '{"folderId":"fld-9","metadata":{"classification":"confidential"}}'
```

Output:
```json
{
  "authz_mode": "enforce",
  "matched_route": "asset_create",
  "plan": {
    "action": "create",
    "app_id": "app_brand_dam",
    "plan": "single",
    "principal": {
      "id": "alice",
      "type": "User"
    },
    "resource": {
      "attributes": {
        "classification": "confidential"
      },
      "id": "fld-9",
      "type": "Folder"
    },
    "tenant_id": "acme"
  }
}
```

#### Test Bulk `CheckCanBatch` Route
```bash
sentinel-proxy test -c examples/sentinel-proxy.yaml \
  -X POST \
  -p "/api/v1/assets/bulk-delete" \
  -H "X-User-Id: alice" \
  -d '{"assetIds":["asset-1","asset-2"]}'
```

#### Test Cookie + `body_form` + `env` Source
```bash
DEFAULT_TENANT_ID=acme sentinel-proxy test -c erp-proxy.yaml \
  -X POST \
  -p "/erp/invoices/approve" \
  -H "Cookie: erp_session=uid:jdoe@corp.local" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "invoice_id=inv-8841&cost_center=EMEA-FIN"
```

---

## 4. `schema` — Export JSON Schema for IDE Autocomplete

Outputs a standard **JSON Schema (Draft-07)** generated directly from `sentinel-proxy`'s Rust config structs. Use it with VS Code (`redhat.vscode-yaml`) or JetBrains IDEs to get real-time autocomplete, hover docs, and squiggly validation while authoring your YAML config.

```bash
sentinel-proxy schema > sentinel-proxy.schema.json
```

Then add this magic comment on line 1 of your `sentinel-proxy.yaml`:

```yaml
# yaml-language-server: $schema=./sentinel-proxy.schema.json
version: "1"
```

---

## 5. `doctor` — Pre-Flight Connectivity Diagnostics

Validates your YAML configuration and runs live pre-flight TCP/HTTP checks against your upstream application, Sentinel PDP (gRPC or HTTP), every configured JWKS endpoint, and your OTLP collector (if enabled). Exits with code `0` when all required checks pass or non-zero if any required dependency is unreachable.

```bash
sentinel-proxy doctor -c <CONFIG_PATH>
```

| Option | Short | Required | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | Yes | Path to the YAML configuration file to diagnose. |

### Example Invocation (Local & Docker)

```bash
# Local binary
SENTINEL_API_KEY="snt_live_..." sentinel-proxy doctor -c sentinel-proxy.yaml

# Via Docker (on the same network as your app / Sentinel)
docker run --rm --network host \
  -e SENTINEL_API_KEY="snt_live_..." \
  -v $(pwd)/sentinel-proxy.yaml:/etc/sentinel/proxy.yaml:ro \
  narioinc89/sentinel-proxy:2.5.0 \
  doctor -c /etc/sentinel/proxy.yaml
```

### Sample Output (Healthy Environment)

```text
[PASS] Config YAML valid (5 routes, transport=Grpc)
[PASS] Upstream reachable: http://127.0.0.1:8080 (0.4 ms)
[PASS] Sentinel PDP (Grpc) reachable: http://127.0.0.1:8081 (1.2 ms)
[PASS] sentinel.api_key is configured
[PASS] JWKS verifier 'corp_oidc' reachable: https://idp.example.com/.well-known/jwks.json (48.3 ms)
[PASS] OTLP collector reachable: http://127.0.0.1:4317 (0.9 ms)

All required pre-flight checks passed.
```

### Sample Output (Failure — Exits Non-Zero)

```text
[PASS] Config YAML valid (5 routes, transport=Grpc)
[FAIL] Upstream unreachable (http://127.0.0.1:8080): TCP connect to 127.0.0.1:8080 failed
[PASS] Sentinel PDP (Grpc) reachable: http://127.0.0.1:8081 (1.1 ms)
[WARN] sentinel.api_key is empty (ensure SENTINEL_API_KEY is set in production)
Error: Doctor found 1 failing check(s)
```

---

## 6. `test-suite` — Declarative CI Assertion Suite

Runs a YAML file of route-matching, extraction, and security assertions against your proxy config **without needing a running Sentinel PDP or upstream app**. Ideal for pull-request CI gates so route/extractor changes can never silently break authorization rules.

```bash
sentinel-proxy test-suite -c <CONFIG_PATH> -t <SUITE_PATH>
```

| Option | Short | Required | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | Yes | Path to the `sentinel-proxy.yaml` configuration file. |
| `--suite <PATH>` | `-t` | Yes | Path to the YAML test suite file containing `tests: [...]`. |

### Sample Input (`test-suite.yaml`)

```yaml
tests:
  - name: "healthz bypasses authorization"
    method: GET
    path: "/healthz"
    expect:
      route: health_and_public
      authz_mode: bypass
      plan: bypass

  - name: "unauthenticated asset GET returns 401"
    method: GET
    path: "/api/v1/assets/hero-banner-q4"
    expect:
      route: asset_item
      error_status: 401

  - name: "authenticated asset DELETE maps to delete action"
    method: DELETE
    path: "/api/v1/assets/hero-banner-q4?tenant=acme"
    headers:
      X-User-Id: "alice"
      X-User-Roles: "Publisher, Editor"
    expect:
      route: asset_item
      plan: single
      app_id: app_brand_dam
      tenant_id: acme
      principal_id: alice
      principal_roles: ["Publisher", "Editor"]
      action: delete
      resource_type: Asset
      resource_id: hero-banner-q4

  - name: "bulk delete builds batch plan"
    method: POST
    path: "/api/v1/assets/bulk-delete"
    headers:
      X-User-Id: "alice"
    body: '{"assetIds":["a1","a2","a3"]}'
    expect:
      route: asset_bulk_delete
      plan: batch
      batch_count: 3

  - name: "path traversal bypass attempt rejected with 400"
    method: GET
    path: "/public/../api/v1/assets/secret"
    expect:
      error_status: 400
```

### Example Invocation

```bash
sentinel-proxy test-suite \
  -c examples/sentinel-proxy.yaml \
  -t examples/test-suite.yaml
```

### Sample Output (All Passing — Exit Code `0`)

```text
[PASS] healthz bypasses authorization
[PASS] unauthenticated asset GET returns 401
[PASS] authenticated asset DELETE maps to delete action
[PASS] bulk delete builds batch plan
[PASS] path traversal bypass attempt rejected with 400 (rejected unsafe path with 400)

Test suite summary: 5 passed, 0 failed
```

### Sample Output (Assertion Failure — Exit Code `1`)

```text
[PASS] healthz bypasses authorization
[FAIL] authenticated asset DELETE maps to delete action:
       - action: expected 'delete', got 'Delete'
       - resource.id: expected 'hero-banner-q4', got 'wrong-id'

Test suite summary: 1 passed, 1 failed
Error: 1 test case(s) failed
```

---

## 7. `init --from-openapi` — Generate Config from OpenAPI 3.0/3.1

Bootstraps a **valid, self-checked, fail-closed** `sentinel-proxy.yaml` from any OpenAPI 3.0 or 3.1 spec (JSON or YAML, local file or live `http(s)://` URL). Automatically detects:
- `components.securitySchemes` (Bearer JWT → `jwt_verifiers`, API key headers/cookies → `principal.id` sources)
- Health/Swagger/OpenAPI endpoints → `authz: bypass`
- Parameterized paths (`/api/v1/orders/{order_id}`) → `resource.type: Order`, `resource.id: { path_param: order_id }`, and `method_map` actions
- Fail-closed catch-all `/*` → `authz: deny`

```bash
sentinel-proxy init --from-openapi <FILE_OR_URL> [OPTIONS]
```

| Option | Short | Default | Description |
|---|---|---|---|
| `--from-openapi <FILE_OR_URL>` | — | *(required)* | Local path or `http(s)://` URL to an OpenAPI 3.0/3.1 JSON or YAML spec. |
| `--app-id <APP_ID>` | — | `app_my_service` | Target Sentinel application ID written to `sentinel.app_id`. |
| `--upstream-port <PORT>` | — | `8080` | Local loopback port written to `upstream.port` (for K8s sidecar mode). |
| `--output <PATH>` | `-o` | *(stdout)* | Output YAML file path. Prints generated YAML to stdout if omitted. |

### Example Invocation

```bash
# From a live Swagger/OpenAPI URL
sentinel-proxy init \
  --from-openapi http://127.0.0.1:8080/openapi/v1.json \
  --app-id app_orders \
  --upstream-port 3000 \
  -o sentinel-proxy.yaml

# Or from a local openapi.yaml file (printing to stdout)
sentinel-proxy init --from-openapi ./openapi.yaml --app-id app_orders
```

### Sample Output

```text
Generated valid sentinel-proxy config at sentinel-proxy.yaml (4 routes)
```

Generated `sentinel-proxy.yaml` preview:

```yaml
# Generated by `sentinel-proxy init --from-openapi ./openapi.json`
# Review resource types, Cedar action names, and JWT verifier settings before production use.
version: "1"
upstream:
  port: 3000
  strip_client_headers:
    - X-Sentinel-*
  inject_headers:
    decision: X-Sentinel-Decision
    policy_version: X-Sentinel-Policy-Version
    principal_id: X-Sentinel-Principal-Id
sentinel:
  mode: remote
  transport: grpc
  endpoint: http://sentinel-rbac-v3-pdp-grpc-headless:8081
  app_id: app_orders
  api_key: ${SENTINEL_API_KEY}
jwt_verifiers:
  oidc_jwt:
    issuer: https://idp.example.com
    audience: app_orders
    jwks_uri: https://idp.example.com/.well-known/jwks.json
    verify_signature: true
defaults:
  principal:
    type: { literal: User }
    id:
      sources:
        - { jwt_claim: sub, verifier: oidc_jwt }
        - { header: X-User-Id }
      transforms: [trim]
      on_missing_status: 401
routes:
  - name: health_and_public
    methods: [GET]
    paths: [/healthz, /readyz]
    authz: bypass
  - name: api_v1_orders_order_id
    methods: [GET, PUT, DELETE]
    path: /api/v1/orders/{order_id}
    action:
      method_map:
        GET: View
        PUT: Update
        DELETE: Delete
    resource:
      type: { literal: Order }
      id: { path_param: order_id }
  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

---

## CI/CD Pipeline Integration (GitHub Actions)

Validate your proxy YAML and smoke-test critical routes on every pull request before deploying:

```yaml
name: Validate Sentinel Proxy Config
on: [pull_request]

jobs:
  validate-proxy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate proxy.yaml syntax & rules
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/deploy/proxy.yaml:/etc/sentinel/proxy.yaml:ro \
            narioinc89/sentinel-proxy:2.5.0 \
            validate -c /etc/sentinel/proxy.yaml

      - name: Smoke-test asset route extraction
        run: |
          docker run --rm \
            -v ${{ github.workspace }}/deploy/proxy.yaml:/etc/sentinel/proxy.yaml:ro \
            narioinc89/sentinel-proxy:2.5.0 \
            test -c /etc/sentinel/proxy.yaml \
              -X DELETE \
              -p "/api/v1/assets/hero-banner-q4" \
              -H "X-User-Id: alice"
```
