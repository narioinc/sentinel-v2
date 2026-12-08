---
id: getting-started-docker-compose
title: Getting Started with Docker Compose
sidebar_label: Docker Compose
---

# Getting Started with Docker Compose

In Docker Compose, each service runs in its own container network namespace. You place `sentinel-proxy` in front of your application container and **only publish `sentinel-proxy`'s port (`8000`) to the host**, keeping your application container reachable exclusively over the internal Docker network.

## Prerequisites

1. A running Sentinel PDP instance (for example via [Clustered Docker Compose](/administrators/docker-compose-cluster) or Kubernetes).
2. A scoped Sentinel App API Key (`snt_live_...`) with `authorize:check` permission for your application (e.g., `app_brand_dam`).

## 1. Create `sentinel-proxy.yaml`

Create a `sentinel-proxy.yaml` file next to your `docker-compose.yml`:

```yaml
version: "1"

server:
  listen_addr: "0.0.0.0:8000"
  admin_listen_addr: "0.0.0.0:9090"   # /healthz, /readyz, /metrics
  max_body_bytes: 1048576

upstream:
  # In Docker Compose, point to the internal service name of your app container
  url: "http://my-api:8080"
  strip_client_headers:
    - "X-Sentinel-*"
  inject_headers:
    decision: "X-Sentinel-Decision"
    policy_version: "X-Sentinel-Policy-Version"
    principal_id: "X-Sentinel-Principal-Id"

sentinel:
  transport: grpc                     # "grpc" (port 8081) or "http" (port 8082)
  endpoint: "${SENTINEL_PDP_ENDPOINT:-http://pdp-api:8081}"
  app_id: "${SENTINEL_APP_ID:-app_brand_dam}"
  api_key: "${SENTINEL_API_KEY}"
  timeout_ms: 500
  on_pdp_error: deny
  enforcement_mode: enforce

defaults:
  principal:
    type: { literal: "User" }
    id:
      sources:
        - header: X-User-Id
        - query: user
      transforms: [trim]
      on_missing_status: 401
    roles:
      sources:
        - header: X-User-Roles
      transforms: [{ split: "," }, trim]
      required: false

routes:
  # Public health check — bypasses Sentinel completely
  - name: health
    methods: [GET]
    paths: ["/healthz", "/readyz"]
    authz: bypass

  # RESTful resource check from URL path param + HTTP method
  - name: asset_item
    methods: [GET, PUT, DELETE]
    path: "/api/v1/assets/{asset_id}"
    action:
      method_map:
        GET: "View"
        PUT: "EditMetadata"
        DELETE: "Delete"
    resource:
      type: { literal: "Asset" }
      id: { path_param: asset_id }

  # JSON body extraction — exact original body is forwarded on ALLOW
  - name: asset_edit_body
    methods: [POST]
    path: "/api/v1/assets/edit"
    action: { literal: "EditMetadata" }
    resource:
      type: { literal: "Asset" }
      id: { body_json: "$.assetId" }

  # Fail-closed catch-all for any unmatched route
  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

## 2. Add `sentinel-proxy` to `docker-compose.yml`

Notice that `my-api` has **no `ports:` mapping** — all external traffic must pass through `sentinel-proxy` on `:8000`:

```yaml
services:
  # Your application — internal only (not published to host)
  my-api:
    image: my-org/my-api:latest
    expose:
      - "8080"
    networks:
      - app-internal

  # Sentinel Sidecar Proxy — only public entry point
  sentinel-proxy:
    image: narioinc89/sentinel-proxy:2.5.0
    command: ["serve", "-c", "/etc/sentinel/proxy.yaml"]
    ports:
      - "8000:8000"       # Protected application traffic
      - "9090:9090"       # Optional: /healthz, /readyz, /metrics
    environment:
      SENTINEL_PDP_ENDPOINT: "${SENTINEL_PDP_ENDPOINT:-http://host.docker.internal:8081}"
      SENTINEL_APP_ID: "${SENTINEL_APP_ID:-app_brand_dam}"
      SENTINEL_API_KEY: "${SENTINEL_API_KEY}"
    volumes:
      - ./sentinel-proxy.yaml:/etc/sentinel/proxy.yaml:ro
    depends_on:
      - my-api
    networks:
      - app-internal
    extra_hosts:
      - "host.docker.internal:host-gateway"

networks:
  app-internal:
    driver: bridge
```

## 3. Validate & Start

Validate your YAML configuration before starting the stack:

```bash
docker run --rm \
  -v $(pwd)/sentinel-proxy.yaml:/etc/sentinel/proxy.yaml:ro \
  narioinc89/sentinel-proxy:2.5.0 \
  validate -c /etc/sentinel/proxy.yaml
```

Start the stack with your Sentinel API key:

```bash
export SENTINEL_API_KEY="snt_live_..."
docker compose up -d
```

## 4. Test Live Requests

```bash
# 1. Health bypass -> 200 OK (skips Sentinel)
curl -i http://localhost:8000/healthz

# 2. Missing identity -> 401 Unauthorized (blocked before PDP & my-api)
curl -i http://localhost:8000/api/v1/assets/hero-banner-q4

# 3. Unauthorized user -> 403 Forbidden (my-api never receives the call)
curl -i -H "X-User-Id: bob" http://localhost:8000/api/v1/assets/hero-banner-q4

# 4. Authorized owner -> 200 OK (forwarded to my-api with X-Sentinel-Decision: allow)
curl -i -H "X-User-Id: alice" http://localhost:8000/api/v1/assets/hero-banner-q4

# 5. JSON body extraction -> 200 OK (extracts $.assetId, forwards untouched body)
curl -i -X POST \
  -H "X-User-Id: alice" \
  -H "Content-Type: application/json" \
  -d '{"assetId":"hero-banner-q4","title":"Updated Banner"}' \
  http://localhost:8000/api/v1/assets/edit

# 6. Inspect live Prometheus metrics
curl -s http://localhost:9090/metrics
```
