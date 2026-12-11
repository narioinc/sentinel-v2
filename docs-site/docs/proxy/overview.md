---
id: overview
title: Sidecar Proxy Overview
sidebar_label: Overview
---

# Sentinel Sidecar Proxy (`sentinel-proxy`)

:::tip Included in Sentinel OSS
`sentinel-proxy` (REST, gRPC, and GraphQL enforcement + embedded Cedar edge mode) and its public Docker Hub image (`narioinc89/sentinel-proxy`) are 100% **Sentinel Open Source Edition**.
:::

`sentinel-proxy` is an **optional, language-agnostic, Rust-based HTTP reverse proxy** that acts as an inline **Policy Enforcement Point (PEP)** in front of any application or API that delegates authorization to Sentinel.

Instead of embedding authorization middleware in every microservice, you can deploy `sentinel-proxy` beside your application (as a Kubernetes Native Sidecar or Docker Compose service) and drive all extraction and enforcement rules from a single **YAML configuration file**.

## How It Works

```mermaid
flowchart LR
    Client["API Client / Ingress"] -->|"HTTP/1.1 or HTTP/2 :8000"| Proxy

    subgraph Pod["Application Pod / Host"]
        Proxy["sentinel-proxy (Rust PEP)\n• Route Matcher\n• YAML Extractor Engine\n• JWKS JWT Verifier\n• Hyper Reverse Proxy"]
        Config["proxy.yaml\n(ConfigMap / File)"] -.-> Proxy
        App["Your App / API\n(127.0.0.1:8080)"]
    end

    Proxy -->|"1. CheckCan / CheckCanBatch\n(gRPC :8081 or HTTP :8082)\n+ X-API-Key + traceparent"| PDP["Sentinel PDP API"]
    PDP -->|"2. Allow / Deny + PolicyVersion"| Proxy
    Proxy -->|"3a. ALLOW: Forward Request\n(+ X-Sentinel-* headers)"| App
    Proxy -.->|"3b. DENY: 401 / 403\n(Your App never sees it)"| Client
```

1. **Intercepts first**: Every incoming HTTP request hits `sentinel-proxy` before it can reach your application.
2. **Extracts authorization inputs via YAML**: Reads `principal`, `action`, `resource`, `tenant_id`, and `context` from anywhere in the request — URL path parameters, query strings, headers, cookies, JWT claims, JSON/form request bodies, HTTP method, or environment variables.
3. **Evaluates against Sentinel PDP**: Calls `AuthzDataPlane.CheckCan` (or `CheckCanBatch` for bulk endpoints) over **gRPC** (default, lowest latency) or **HTTP**.
4. **Enforces inline**:
   - **ALLOW**: Strips spoofed `X-Sentinel-*` headers, injects verified decision/principal headers, and reverse-proxies the original request (with untouched body) to your application.
   - **DENY**: Immediately returns `403 Forbidden` (RFC 7807 `application/problem+json`) without ever contacting your application.

## Key Capabilities

| Feature | Details |
|---|---|
| **100% Optional** | Use `sentinel-proxy` standalone, use Sentinel SDKs directly, or combine both (edge/route enforcement in proxy + fine-grained checks in code). |
| **Zero App Code Changes** | Works in front of any HTTP service (Node.js, Python, Java, Go, .NET, PHP, legacy monoliths). |
| **Sub-Millisecond Proxy Overhead** | Built in Rust (`tokio` + `hyper` 1.x + `tonic`), distroless `nonroot` image, ~10–25 MB RSS. |
| **Smart Body Streaming** | Routes that do not inspect the body stream with **zero buffering**. Routes using `body_json` or `body_form` buffer up to `max_body_bytes` and replay the exact original bytes on `ALLOW`. |
| **12 Data Sources + 8 Transforms** | Extract from headers, query, path params, cookies, JWKS-verified JWTs, JSONPath/JSON Pointer, form bodies, env vars, method maps, templates, and request metadata. |
| **Safe Rollouts (`shadow` mode)** | Evaluate policies live against production traffic, emit metrics & logs on denies, and still forward traffic until your YAML rules are verified. |
| **Fail-Closed by Default** | Missing identity (`401`), missing resource (`403`), unmatched routes (`403`), or PDP outages (`503`) deny by default. |
| **Built-In CLI Tooling** | `validate`, `test` (dry-run extraction without a running Sentinel), and `schema` (JSON Schema for IDE YAML autocomplete). |
| **Observability** | Prometheus `/metrics`, `/healthz`, `/readyz` on `:9090`, plus W3C `traceparent` propagation into Jaeger. |

## When to Use Sidecar Proxy vs. SDKs

| Scenario | Recommended Approach |
|---|---|
| Legacy apps or polyglot microservices where you don't want to modify code | **Sidecar Proxy (`sentinel-proxy`)** |
| Uniform REST/HTTP route-level & payload-level RBAC/ABAC | **Sidecar Proxy (`sentinel-proxy`)** |
| Filtering database query result lists (`CheckCanBatch` on 50+ DB rows) or UI button matrices (`/permissions`) | **Sentinel SDK** (or **Hybrid**: Proxy at the edge + SDK inside app) |

## Developer CLI Quick Reference

```bash
# Validate YAML syntax, JSONPaths, regexes, and route patterns (ideal for CI)
sentinel-proxy validate -c sentinel-proxy.yaml

# Dry-run extraction against a simulated HTTP request (no running Sentinel needed)
sentinel-proxy test -c sentinel-proxy.yaml \
  -X POST \
  -p "/api/v1/assets?tenant=acme" \
  -H "X-User-Id: alice" \
  -d '{"folderId":"fld-9","metadata":{"classification":"confidential"}}'

# Export JSON Schema for VS Code / JetBrains YAML autocomplete
sentinel-proxy schema > sentinel-proxy.schema.json

# Start the sidecar proxy
SENTINEL_API_KEY="snt_live_..." sentinel-proxy serve -c sentinel-proxy.yaml
```
