---
id: transforms-and-routing
title: Transforms, Routing & Security Controls
sidebar_label: Transforms & Routing
---

# Transforms, Routing & Security Controls

## Value Transforms

Every full extractor spec supports an ordered `transforms` pipeline applied sequentially after a source matches. Transforms operate on both single strings and string arrays (such as `principal.roles`).

| Transform | YAML Syntax | Example Input → Output |
|---|---|---|
| `trim` | `trim` | `"  alice  "` → `"alice"` |
| `lowercase` | `lowercase` | `"Alice@Acme.IO"` → `"alice@acme.io"` |
| `uppercase` | `uppercase` | `"emea"` → `"EMEA"` |
| `strip_prefix` | `{ strip_prefix: "usr_" }` | `"usr_alice"` → `"alice"` |
| `strip_suffix` | `{ strip_suffix: "@corp.local" }` | `"alice@corp.local"` → `"alice"` |
| `regex_extract` | `{ regex_extract: { pattern: "^uid:([a-z0-9]+)$", group: 1 } }` | `"uid:alice42"` → `"alice42"` |
| `split` | `{ split: "," }` | `"Viewer, Editor"` → `["Viewer", " Editor"]` |
| `default` | `{ default: "public" }` | *(missing/empty)* → `"public"` |

### Chaining Multiple Transforms

Transforms execute top-to-bottom:

```yaml
defaults:
  principal:
    type: { literal: "User" }
    id:
      sources:
        - header: X-User-Id
        - cookie: legacy_uid
      transforms:
        - trim
        - strip_prefix: "usr_"
        - strip_suffix: "@acme.com"
        - lowercase
      on_missing_status: 401
    roles:
      sources:
        - header: X-User-Roles
      transforms:
        - split: ","        # " Viewer , Editor " -> [" Viewer ", " Editor "]
        - trim              # -> ["Viewer", "Editor"]
      required: false
```

---

## Route Matching & Ordering

Routes under `routes:` are evaluated **in declaration order** (first match wins).

- **`methods`**: Optional list of HTTP verbs (`[GET, POST, PUT, PATCH, DELETE]`). Omit or leave empty to match any method.
- **`path` / `paths`**: Supports exact paths (`/healthz`), named parameters (`/api/v1/assets/{asset_id}`), and prefix wildcards (`/public/*`, `/*`).

### Per-Route `authz` Modes

| Mode | Behavior |
|---|---|
| `enforce` *(default)* | Extract inputs, call Sentinel PDP, forward on `ALLOW`, return `403 Forbidden` on `DENY`. |
| `shadow` | Extract inputs, call Sentinel PDP, log & count `shadow_deny` on `DENY`, **still forward** to upstream with `X-Sentinel-Decision: shadow-deny`. |
| `bypass` | Skip extraction & PDP completely; stream request directly to upstream. |
| `deny` | Immediately return `403 Forbidden` without calling PDP or upstream (ideal for catch-all `/*`). |

```yaml
routes:
  - name: public_health
    methods: [GET]
    paths: ["/healthz", "/readyz", "/public/*"]
    authz: bypass

  - name: beta_reports_rollout
    methods: [GET]
    path: "/api/v2/reports/{report_id}"
    authz: shadow
    action: { literal: "View" }
    resource:
      type: { literal: "Report" }
      id: { path_param: report_id }

  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

---

## Security & Resilience Controls

`sentinel-proxy` enforces strict defensive defaults at the HTTP layer before any route matching or authorization check runs:

### 1. Strict Request Path & Header Hygiene (Always Enforced)
- **Path traversal & encoding rejection (`400 Bad Request`)**: Requests containing dot-segments (`/.`, `/..`, `/public/../api`), double slashes (`//`), backslashes (`\`), null bytes (`%00`), or percent-encoded path delimiters/dots (`%2f`, `%5c`, `%2e`) are rejected immediately before route matching. This prevents proxy-vs-upstream normalization bypasses (such as `/public/../api/secret` matching a `/public/*` bypass rule).
- **Duplicate `Authorization` rejection (`400 Bad Request`)**: Requests carrying multiple `Authorization` headers are rejected to prevent parser disagreement between the proxy and downstream services.
- **Strict `app_id` validation (`400 Bad Request`)**: Extracted `app_id` values must match `^[A-Za-z0-9._-]+$` (rejecting `/` and `..`) to prevent URL path injection against Sentinel's HTTP PDP endpoint.
- **RFC 9110 §7.6.1 `Connection` hop-by-hop stripping**: Any header names listed inside an incoming `Connection:` header are stripped alongside standard hop-by-hop headers before forwarding.

### 2. Header Anti-Spoofing & Trusted Injection
All configured `inject_headers.*` header names are **automatically stripped** from incoming client requests (even on `bypass` routes and even if omitted from `strip_client_headers`), so callers can never forge trusted identity or decision headers:

```yaml
upstream:
  port: 8080
  strip_client_headers:
    - "X-Sentinel-*"
    - "X-Internal-Auth"
  inject_headers:
    decision: "X-Sentinel-Decision"
    policy_version: "X-Sentinel-Policy-Version"
    principal_id: "X-Sentinel-Principal-Id"
    tenant_id: "X-Sentinel-Tenant-Id"
```

### 3. Untrusted `X-Forwarded-For` Protection
By default (`server.trust_forwarded_headers: false`), `request_meta: client_ip` uses the direct TCP peer IP so untrusted callers cannot spoof `X-Forwarded-For`. Only enable `trust_forwarded_headers: true` when `sentinel-proxy` sits behind a trusted Ingress Controller or load balancer that overwrites `X-Forwarded-For`:

```yaml
server:
  trust_forwarded_headers: true         # default: false (opt-in behind trusted Ingress/LB)
  request_timeout_ms: 30000             # enforced on body reads (408) and upstream calls (504)
  max_body_bytes: 1048576               # 1 MiB cap for body-inspecting routes (413)
```

### 4. Fail-Closed Defaults, Timeouts & Body Limits
- **`on_pdp_error: deny`** *(default)*: Returns `503 Service Unavailable` if Sentinel PDP is unreachable or times out (`sentinel.timeout_ms`).
- **`server.request_timeout_ms`** *(default `30000` ms)*: Enforced on both buffered body reads (`408 Request Timeout`) and upstream requests (`504 Gateway Timeout`).
- **`server.max_body_bytes`** *(default `1048576` = 1 MiB)*: Protects against memory exhaustion on routes that inspect JSON/form bodies (`413 Payload Too Large`).
- **Pre-compiled extractors**: All `regex_extract` patterns and `body_json` JSONPaths are compiled once at startup with zero per-request compilation overhead.

### Optional Short-TTL Decision Cache
For read-heavy APIs where a few seconds of cache TTL is acceptable, enable the bounded lock-free `moka` cache:

```yaml
sentinel:
  cache:
    enabled: true
    ttl_seconds: 5
    max_entries: 10000
```

### Zero-Downtime Hot-Reload (`SIGHUP` + Kubernetes `ConfigMap`)
By default (`serve` without `--no-hot-reload`), `sentinel-proxy` watches the config file's parent directory (handling Kubernetes `ConfigMap` atomic `..data` symlink swaps) and listens for Unix `SIGHUP`. On change, the new YAML is validated and compiled first; if valid, traffic swaps atomically via lock-free `ArcSwap` with zero dropped connections. If invalid, the reload is rejected (`sentinel_proxy_config_reloads_total{result="error"}`) and the previous valid config continues serving uninterrupted.

### Embedded Cedar Edge Mode (Ultra-Low Latency Local Evaluation)
For ultra-low latency (`< 0.1 ms` in release builds) or resilience against PDP network partitions, switch `sentinel.mode` from `remote` (default) to `embedded`. `sentinel-proxy` embeds the official Rust `cedar-policy` engine in-process and periodically syncs active policies, PIP entities, and role grants from Sentinel's Control Plane:

```yaml
sentinel:
  mode: embedded                        # "remote" (default) | "embedded"
  endpoint: "http://sentinel-rbac-v3-control-svc:8080"
  app_id: "app_brand_dam"
  api_key: "${SENTINEL_API_KEY}"
  embedded:
    control_plane_url: "http://sentinel-rbac-v3-control-svc:8080"
    policy_id: "default"
    sync_interval_seconds: 15
```

### Opt-In OpenTelemetry Distributed Tracing (OTLP + Jaeger)
Tracing is **zero-cost when disabled** (`telemetry.otel.enabled: false` by default). When enabled, `sentinel-proxy` exports OTLP gRPC spans to Jaeger and propagates W3C `traceparent` headers into both Sentinel PDP and your upstream application so a single distributed trace spans the entire request lifecycle:

```yaml
telemetry:
  otel:
    enabled: true
    service_name: "sentinel-proxy"
    otlp_endpoint: "${OTEL_EXPORTER_OTLP_ENDPOINT:-http://jaeger-otlp:4317}"
  prometheus:
    enabled: true
```

Critical spans emitted by `sentinel-proxy`:
- `sentinel.proxy.request` — Root HTTP span (`http.request.method`, `url.path`, `sentinel.route`, `sentinel.decision`, `http.response.status_code`). Joins any incoming W3C `traceparent`.
- `sentinel.proxy.extract` — YAML route extraction & body parsing (`sentinel.requires_body`, `sentinel.app_id`, `sentinel.principal.id`, `sentinel.action`, `sentinel.resource.type`, `sentinel.resource.id`).
- `sentinel.proxy.jwt_verify` — Child span emitted when verifying JWT/JWKS tokens (`sentinel.jwt.verifier`, `sentinel.jwt.verify_signature`).
- `sentinel.proxy.pdp_check` — Sentinel PDP gRPC/HTTP round-trip (`sentinel.transport`, `sentinel.decision.allowed`, `sentinel.decision.cached`, `sentinel.policy_version`, `sentinel.pdp.duration_ms`). Correlates directly with `sentinel-pdp-api`'s `sentinel.pdp.check_can` and `sentinel.pip.hydrate_slice` spans.
- `sentinel.proxy.upstream_forward` — Downstream reverse-proxy call (`upstream.url`, `http.response.status_code`). Omitted on `DENY`, visually confirming the downstream app was never called.

:::warning Cedar Schema Validation & `context`
Sentinel validates authorization requests against your application's active Cedar schema. **Only extract `context:` keys that are declared in your Cedar schema's `action ... appliesTo { context: { ... } }` block.** Sending undeclared context attributes causes Cedar schema validation to deny the request.
:::
