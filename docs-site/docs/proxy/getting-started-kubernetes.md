---
id: getting-started-kubernetes
title: Getting Started with Kubernetes (Native Sidecar)
sidebar_label: Kubernetes
---

# Getting Started with Kubernetes (Native Sidecar)

In Kubernetes (1.29+), the recommended way to run `sentinel-proxy` is as a **Kubernetes Native Sidecar** (`initContainers` with `restartPolicy: Always`).

### Why Native Sidecars Work So Cleanly
- **Startup ordering**: Kubernetes starts `sentinel-proxy` and waits for its `/readyz` startup probe **before** starting your application container.
- **Graceful shutdown**: Kubernetes keeps `sentinel-proxy` alive until your application finishes draining connections on Pod termination.
- **Shared loopback (`127.0.0.1`)**: Because both containers share the Pod network namespace, your application binds to `127.0.0.1:8080` (unreachable from outside the Pod), and your Kubernetes `Service` routes traffic **only** to `sentinel-proxy` on `:8000`.
- **No `upstream.url` required**: When `upstream` is omitted (or you set `upstream: { port: 8080 }`), `sentinel-proxy` automatically forwards allowed requests to `http://127.0.0.1:8080`.
- **Unprivileged**: Runs as `distroless:nonroot` with zero `NET_ADMIN` / `iptables` privileges required.

## 1. Create the Sentinel API Key Secret

Create a Kubernetes Secret holding your application's scoped `authorize:check` API key:

```bash
kubectl create secret generic my-api-sentinel-key \
  --from-literal=api-key='snt_live_...'
```

## 2. Deploy ConfigMap, Native Sidecar Deployment & Service

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: my-api-sentinel-proxy-config
data:
  proxy.yaml: |
    version: "1"
    server:
      listen_addr: "0.0.0.0:8000"
      admin_listen_addr: "127.0.0.1:9090"

    # No upstream.url needed in a K8s Pod — defaults to http://127.0.0.1:8080.
    # Change `port` (or set UPSTREAM_PORT env var) if your app listens on another port.
    upstream:
      port: 8080
      strip_client_headers: ["X-Sentinel-*"]
      inject_headers:
        decision: "X-Sentinel-Decision"
        policy_version: "X-Sentinel-Policy-Version"
        principal_id: "X-Sentinel-Principal-Id"

    sentinel:
      transport: grpc
      endpoint: "${SENTINEL_PDP_ENDPOINT}"
      app_id: "${SENTINEL_APP_ID}"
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
          on_missing_status: 401

    routes:
      - name: health
        methods: [GET]
        paths: ["/healthz", "/readyz"]
        authz: bypass
      - name: assets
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
      - name: fallback
        paths: ["/*"]
        authz: deny
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-api
spec:
  replicas: 2
  selector:
    matchLabels:
      app: my-api
  template:
    metadata:
      labels:
        app: my-api
    spec:
      # 1. Kubernetes Native Sidecar (K8s 1.29+)
      initContainers:
        - name: sentinel-proxy
          image: narioinc89/sentinel-proxy:2.5.0
          restartPolicy: Always
          args: ["serve", "-c", "/etc/sentinel/proxy.yaml"]
          ports:
            - name: http
              containerPort: 8000
            - name: admin
              containerPort: 9090
          env:
            - name: SENTINEL_PDP_ENDPOINT
              value: "http://sentinel-rbac-v3-pdp-grpc-headless.rbac-v3.svc.cluster.local:8081"
            - name: SENTINEL_APP_ID
              value: "app_brand_dam"
            - name: SENTINEL_API_KEY
              valueFrom:
                secretKeyRef:
                  name: my-api-sentinel-key
                  key: api-key
          volumeMounts:
            - name: proxy-config
              mountPath: /etc/sentinel
              readOnly: true
          startupProbe:
            httpGet:
              path: /readyz
              port: 9090
            periodSeconds: 2
            failureThreshold: 15
          readinessProbe:
            httpGet:
              path: /readyz
              port: 9090
            periodSeconds: 5
          livenessProbe:
            httpGet:
              path: /healthz
              port: 9090
            periodSeconds: 10
          resources:
            requests:
              cpu: "25m"
              memory: "24Mi"
            limits:
              cpu: "250m"
              memory: "96Mi"

      # 2. Your application — binds ONLY to 127.0.0.1:8080
      containers:
        - name: my-api
          image: my-org/my-api:latest
          env:
            - name: BIND_ADDR
              value: "127.0.0.1:8080"

      volumes:
        - name: proxy-config
          configMap:
            name: my-api-sentinel-proxy-config
---
apiVersion: v1
kind: Service
metadata:
  name: my-api
spec:
  selector:
    app: my-api
  ports:
    # Service points ONLY to sentinel-proxy (:8000), never directly to my-api (:8080)
    - name: http
      port: 80
      targetPort: 8000
```

## 3. Safe Production Rollout with `shadow` Mode

When onboarding an existing production service, start with `enforcement_mode: shadow`:

```yaml
sentinel:
  enforcement_mode: shadow
```

In `shadow` mode:
- `sentinel-proxy` runs all YAML extractors and calls Sentinel PDP on every request.
- If Sentinel returns `Deny`, the proxy logs a warning, increments `sentinel_proxy_decisions_total{decision="shadow_deny"}` on `:9090/metrics`, and **still forwards the request** to your app (with `X-Sentinel-Decision: shadow-deny`).
- Once `shadow_deny` matches your expected unauthorized traffic, flip `enforcement_mode: enforce` (or enable `authz: enforce` route-by-route!).

:::tip Pre-1.29 Clusters
If you are on Kubernetes `< 1.29`, move the `sentinel-proxy` container block from `initContainers` into `containers` and remove `restartPolicy: Always`. Everything else stays identical.
:::
