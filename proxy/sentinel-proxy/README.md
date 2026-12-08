# `sentinel-proxy` — Optional Rust Sidecar Proxy (PEP)

`sentinel-proxy` is an optional, YAML-driven Rust reverse proxy that sits inline between incoming HTTP clients and your application service. It extracts `principal`, `action`, `resource`, `tenant_id`, and `context` from any part of the HTTP request (path params, query params, headers, cookies, JWT claims, JSON/form body, or HTTP method), checks authorization against Sentinel's PDP (`AuthzDataPlane.CheckCan` / `CheckCanBatch` over gRPC or HTTP), and **only forwards the request to your application if authorization passes**.

## Quick Start

```bash
# 1. Validate a YAML configuration file
cargo run -- validate -c examples/sentinel-proxy.yaml

# 2. Dry-run extraction against a simulated HTTP request (no Sentinel needed)
cargo run -- test -c examples/sentinel-proxy.yaml \
  -X POST \
  -p "/api/v1/assets?tenant=acme" \
  -H "X-User-Id: alice" \
  -d '{"folderId":"fld-9","metadata":{"classification":"confidential"}}'

# 3. Export JSON Schema for IDE autocomplete
cargo run -- schema > sentinel-proxy.schema.json

# 4. Run the sidecar proxy
SENTINEL_API_KEY="sk_..." cargo run --release -- serve -c examples/sentinel-proxy.yaml
```

## Building the Docker Image

Run from the repository root:

```bash
docker build -f proxy/sentinel-proxy/Dockerfile -t narioinc89/sentinel-proxy:2.5.0 .
```
