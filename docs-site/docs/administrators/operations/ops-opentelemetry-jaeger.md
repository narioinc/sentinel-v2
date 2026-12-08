---
title: OpenTelemetry & Jaeger Diagnostics
sidebar_label: OpenTelemetry & Jaeger
---

# OpenTelemetry & Jaeger Distributed Tracing

Sentinel v2 supports **opt-in OpenTelemetry OTLP trace export** paired with **Jaeger** for distributed trace storage and querying inside the **Sentinel Service Admin Portal**.

By default, OpenTelemetry is **disabled** (`OpenTelemetry__Enabled=false`) so zero spans are buffered in memory or written to the application database.

---

## Required Environment Variables

Configure these environment variables on `control-api`, `pdp-api`, and `worker` (or set them in Helm `values.yaml`):

| Environment Variable | Alias | Default | Description |
|---|---|---|---|
| `OpenTelemetry__Enabled` | `OTEL_ENABLED` | `false` | Set to `true` to enable OTLP trace export and the Service Admin Portal OpenTelemetry UI. |
| `OpenTelemetry__OtlpEndpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT` | *(empty)* | Jaeger or OTel Collector OTLP gRPC ingest endpoint (e.g. `http://jaeger-otlp:4317`). |
| `OpenTelemetry__JaegerQueryUrl` | `JAEGER_QUERY_URL` | *(empty)* | Jaeger Query HTTP API URL queried by the Service Admin Portal (e.g. `http://jaeger-query:16686`). |
| `OpenTelemetry__ServiceName` | `OTEL_SERVICE_NAME` | Per-service | Distinct per deployment in Helm: `sentinel-control-api`, `sentinel-pdp-api`, and `sentinel-worker`. |

## Instrumented Bottleneck Spans

All Sentinel components share a zero-cost `ActivitySource` (`Sentinel.Authz`) that is a no-op when disabled and emits structured bottleneck spans when enabled:

* **Data Plane (`sentinel-pdp-api`)**: `sentinel.pdp.check_can`, `sentinel.cache.get_version_bundle` (`sentinel.cache_hit`), `sentinel.pip.hydrate_slice` (`principal_cache_hit`, `principal_ancestors`, `role_grants`), `sentinel.cedar.compile_bundle`, plus ASP.NET Core HTTP/gRPC and `Npgsql` SQL spans.
* **Control Plane (`sentinel-control-api`)**: `sentinel.control.publish_bundle`, `sentinel.cedar.compile_bundle`, `sentinel.ai.generate_cedar` (`ai_mode`), plus ASP.NET Core HTTP/gRPC and `Npgsql` SQL spans.
* **Background Worker (`sentinel-worker`)**: `sentinel.worker.audit_flush` (`batch_size`), `sentinel.worker.reap_expired_jit_roles` (`reaped_count`), `sentinel.kafka.consume_asset_event`, plus `Npgsql` SQL spans.

---

## Enabling via Helm (Kubernetes / Minikube)

### 1. Deploy Jaeger (All-in-One Example)

```bash
kubectl -n sentinel create deployment jaeger --image=jaegertracing/all-in-one:1.63.0
kubectl -n sentinel expose deployment jaeger --port=4317 --name=jaeger-otlp
kubectl -n sentinel expose deployment jaeger --port=16686 --name=jaeger-query
```

### 2. Enable OpenTelemetry in Sentinel Helm Values

```bash
helm upgrade sentinel ./deploy/helm/sentinel -n sentinel --reuse-values \
  --set openTelemetry.enabled=true \
  --set openTelemetry.otlpEndpoint="http://jaeger-otlp:4317" \
  --set openTelemetry.jaegerQueryUrl="http://jaeger-query:16686" \
  --set openTelemetry.serviceName="sentinel-authz-api"
```

Or configure permanently in `deploy/helm/sentinel/values.yaml`:

```yaml
openTelemetry:
  enabled: true
  otlpEndpoint: "http://jaeger-otlp:4317"
  jaegerQueryUrl: "http://jaeger-query:16686"
  serviceName: "sentinel-authz-api"
```

---

## Enabling via Docker Compose

Add Jaeger and set the environment variables on `control-api` and `pdp-api`:

```yaml
services:
  jaeger:
    image: jaegertracing/all-in-one:1.63.0
    ports:
      - "16686:16686" # Jaeger UI & Query API
      - "4317:4317"   # OTLP gRPC ingest

  control-api:
    environment:
      OpenTelemetry__Enabled: "true"
      OpenTelemetry__OtlpEndpoint: "http://jaeger:4317"
      OpenTelemetry__JaegerQueryUrl: "http://jaeger:16686"
      OpenTelemetry__ServiceName: "sentinel-authz-api"
```

---

## Viewing Traces in the Service Admin Portal

1. Open the **Sentinel Service Admin Portal** (separate from the customer Organization Admin Portal) and authenticate with `X-Platform-Admin-Key`.
2. Navigate to the **OpenTelemetry** tab.
3. The portal queries `GET /api/v1/admin/telemetry/otel` (strictly blocked with `403 Forbidden` for end-user org sessions), which fetches live traces from Jaeger's `/api/traces` API and displays:
   - Service resource attributes, OTLP endpoint, and Jaeger Query status
   - Latency percentiles (`p50`, `p95`, `p99`), error rate, GC heap, and ThreadPool metrics
   - Interactive Trace/Span waterfall with Trace ID filtering and click-to-inspect Span Attributes
