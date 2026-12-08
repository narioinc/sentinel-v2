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

Loads and validates the YAML config, pre-compiles all routes, regexes, and JSONPaths, initializes optional OpenTelemetry OTLP tracing, and starts both the **data-plane reverse proxy** (`server.listen_addr`, default `0.0.0.0:8000`) and the **admin server** (`server.admin_listen_addr`, default `127.0.0.1:9090` serving `/healthz`, `/readyz`, `/metrics`).

```bash
sentinel-proxy serve -c <CONFIG_PATH>
```

| Option | Short | Required | Description |
|---|---|---|---|
| `--config <PATH>` | `-c` | Yes | Path to the YAML configuration file. |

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
