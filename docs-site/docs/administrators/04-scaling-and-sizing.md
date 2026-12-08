---
id: scaling-and-sizing
title: Scaling Architecture & Capacity Sizing Guide
sidebar_label: Scaling & Capacity Sizing
---

# Scaling Architecture & Capacity Sizing Guide

Sentinel v2 is intentionally split into **independent planes** so you only scale the exact components under load—instead of over-provisioning databases, workers, or admin portals just because your runtime authorization traffic spikes.

This guide explains:
1. How all Sentinel components connect and communicate.
2. Which components scale horizontally, vertically, or by partition count—and **what drives each one**.
3. Operational clues and metrics that tell you **when and what to scale**.
4. Concrete **T-shirt sizing profiles** (with Helm `values.yaml` snippets) and back-of-the-envelope capacity formulas.

---

## 1. Component Topology & Connections

Every request follows one of three distinct paths: the **Data Plane (hot path)**, the **Control Plane (management path)**, or the **Background Event Path**.

```mermaid
flowchart TB
    subgraph Callers["External Callers & Users"]
        AppSDK["App Backends (SDKs)"]
        AppSidecar["App Pods + sentinel-proxy Sidecar"]
        Users["Org Admins, Developers & Ops"]
        IdP["Enterprise IdP (Okta / Entra / SCIM)"]
    end

    subgraph Edge["Ingress & L7 Load Balancing"]
        Ingress["HTTPS Ingress / Envoy L7"]
        GrpcLB["gRPC Headless Service / L7 HTTP/2 LB"]
    end

    subgraph UIs["Static Frontend Portals (Nginx ~12 MB)"]
        AdminUI["admin-portal"]
        PlayUI["policy-playground"]
        SvcUI["service-admin-portal"]
    end

    subgraph DataPlane["Data Plane — Scales with Authz QPS"]
        PDP1["authz-pdp-api #1 (L1 RAM Cache + Cedar FFI)"]
        PDP2["authz-pdp-api #2 (L1 RAM Cache + Cedar FFI)"]
        PDPN["authz-pdp-api #N ..."]
    end

    subgraph ControlPlane["Control Plane — Scales with Admin / CI Traffic"]
        Ctrl1["authz-control-api #1"]
        Ctrl2["authz-control-api #2"]
    end

    subgraph WorkerPlane["Event & Maintenance Plane — Scales with Kafka Partitions"]
        W1["authz-worker #1"]
        W2["authz-worker #2"]
    end

    subgraph Infra["Bring-Your-Own Infrastructure (BYOI)"]
        Redis["Redis (Pub/Sub Hot-Swap + L2 Cache)"]
        PgB["PgBouncer Connection Pool"]
        PgRW["PostgreSQL Primary (RW)"]
        PgRO["PostgreSQL Read Replica (RO)"]
        Kafka["Apache Kafka (Asset Lifecycle Topics)"]
        Jaeger["Jaeger / OTel Collector (Optional)"]
    end

    AppSDK -->|"HTTP/2 gRPC :8081 or HTTP :8080"| GrpcLB
    AppSidecar -->|"gRPC :8081 (or Edge Embedded Sync)"| GrpcLB
    AppSidecar -.->|"Embedded Edge Bundle Poll"| Ctrl1
    Users --> Ingress
    IdP -->|"OIDC / SCIM 2.0"| Ingress

    Ingress --> AdminUI
    Ingress --> PlayUI
    Ingress --> SvcUI
    AdminUI --> Ctrl1
    PlayUI --> PDP1
    PlayUI --> Ctrl1
    SvcUI --> Ctrl1

    GrpcLB --> PDP1
    GrpcLB --> PDP2
    GrpcLB --> PDPN

    Ctrl1 -->|"Writes & Policy Publishes"| PgB
    Ctrl2 -->|"Writes & Policy Publishes"| PgB
    PDP1 -->|"L2 Miss Hydration & Read Queries"| PgB
    PDP2 -->|"L2 Miss Hydration & Read Queries"| PgB
    PgB -->|"RW Pool"| PgRW
    PgB -->|"RO Pool"| PgRO

    Ctrl1 -->|"Pub/Sub: sentinel:active-version-changed"| Redis
    Redis -.->|"Sub-50ms RAM Hot-Swap"| PDP1
    Redis -.->|"Sub-50ms RAM Hot-Swap"| PDP2
    Redis -.->|"Sub-50ms RAM Hot-Swap"| PDPN

    Kafka -->|"Consumer Group: sentinel-asset-projector"| W1
    Kafka -->|"Consumer Group: sentinel-asset-projector"| W2
    W1 --> PgB
    W2 --> PgB
    W1 -->|"Evict Stale Entity Cache"| Redis

    PDP1 -.->|"Opt-in OTLP gRPC :4317"| Jaeger
    Ctrl1 -.->|"Opt-in OTLP gRPC :4317"| Jaeger
    W1 -.->|"Opt-in OTLP gRPC :4317"| Jaeger
```

---

## 2. How Each Component Scales

Not every component scales the same way. Scaling the wrong tier wastes cloud spend without improving latency.

```mermaid
flowchart LR
    subgraph AutoHPA["Elastic Horizontal Scaling (HPA)"]
        PDP["authz-pdp-api\n3 -> 30+ pods\nTrigger: CPU 60-65% or QPS"]
        Sidecar["sentinel-proxy\n1:1 with Host App Pod\nScales automatically with app"]
    end

    subgraph ModerateHPA["Modest HA Scaling"]
        Ctrl["authz-control-api\n2 -> 6 pods\nTrigger: Admin/Replay/SCIM load"]
        Worker["authz-worker\n2 -> N pods\nCap: Kafka Topic Partitions"]
    end

    subgraph FixedHA["Fixed Low Footprint (No HPA Needed)"]
        UI["admin-portal / policy-playground /\nservice-admin-portal / docs-site\n1 -> 2 pods each (~12 MB RAM)"]
    end

    subgraph DataScaling["Data Tier Scaling"]
        PG["PostgreSQL + PgBouncer\nPrimary: Vertical (Writes)\nReplicas: Horizontal (Reads)"]
        RD["Redis\nHA Sentinel/Cluster\nLow RAM, High Fan-Out"]
        KF["Kafka\nIncrease Partitions\nbefore scaling Workers"]
    end

    Sidecar --> PDP
    PDP --> PG
    PDP --> RD
    Ctrl --> PG
    Ctrl --> RD
    KF --> Worker
    Worker --> PG
```

### Component-by-Component Scaling Breakdown

| Component | Scaling Pattern | Primary Bottleneck | Typical Replicas | Key Scaling Notes |
| --- | --- | --- | --- | --- |
| **`authz-pdp-api`** | **Horizontal (HPA)** | **CPU** (Cedar evaluation + JSON/gRPC serialization) | `3` to `30+` | Stateless with in-memory compiled Cedar bundles (L1). Scales linearly with `/can`, `/can-batch`, and `/permissions` QPS. **Always use L7 load balancing (Envoy/Linkerd/Istio) or gRPC client-side round-robin** for HTTP/2 so traffic distributes evenly across new pods. |
| **`sentinel-proxy`** *(optional)* | **1:1 Co-Scaled Sidecar** | **CPU** (request parsing & JWT verify) | `1` per app pod | Scales automatically alongside your application pods. For ultra-high QPS (`>10k QPS`) or multi-region edge, enable **Embedded Cedar Edge Mode** so policy checks execute in-process at `<0.1 ms` with zero network hops to `authz-pdp-api`. |
| **`authz-control-api`** | **Modest Horizontal (HPA)** | **Memory & DB Writes** (policy compilation, What-If Replay, SCIM, audit exports) | `2` to `6` | Handles infrequent writes and governance workflows. Even at 50,000 PDP QPS, 2–4 Control Plane pods are usually sufficient unless you run heavy concurrent What-If Replays or bulk SCIM imports. |
| **`authz-worker`** | **Partition-Bound Horizontal** | **Kafka Consumer Lag** | `2` to `# partitions` | Consumes Kafka asset/entity lifecycle events and runs the background JIT temporary-role reaper. **Never set replicas higher than your Kafka topic partition count**—extra pods sit idle. |
| **React Portals & Docs** | **Fixed HA** | None (static Nginx) | `1` to `2` | Distroless Nginx containers (~12 MB RAM each). Only run `2` replicas for zero-downtime rolling upgrades and AZ redundancy. |
| **PostgreSQL + PgBouncer** | **Vertical (Primary) + Read Replicas** | **Connections & Audit Write IOPS** | `1` Primary + `1–2` RO Replicas | Put **PgBouncer (transaction pooling)** in front of PostgreSQL whenever `pdpApi` scales beyond ~5 pods. Route `ConnectionStrings__PostgresReadOnly` to a Read Replica to isolate audit/replay queries from hot-path writes. |
| **Redis** | **HA Primary/Replica** | **Pub/Sub Connections & Network** | `1` Primary + `1–2` Replicas | Stores L2 entity cache slices and broadcasts `<50 ms` invalidation events (`sentinel:*`). Memory usage is small (typically `256 MB – 2 GB`), so prioritize low network latency and HA over large RAM. |
| **Apache Kafka** | **Partition Scaling** | **Event Ingestion Rate** | `3` Brokers (KRaft) | Only required if you stream external entity/asset lifecycle events into Sentinel. Increase topic partitions first before adding `authz-worker` pods. |

---

## 3. Diagnostic Clues: Which Component Needs Scaling?

Use these operational signals from Prometheus, Jaeger (`/api/v1/admin/telemetry/otel`), and the **Service Admin System Health Dashboard** to pinpoint bottlenecks accurately:

| Observed Symptom / Metric Clue | Root Cause | Recommended Action |
| --- | --- | --- |
| **`authz-pdp-api` CPU > 65% and p99 `/can` latency rising** | Hot-path Cedar evaluation is CPU-saturated. | Increase `pdpApi.autoscaling.maxReplicas` or lower `targetCPUUtilizationPercentage` to `60`. Prefer **gRPC** and **`/can-batch`** for list/grid UIs. |
| **One `authz-pdp-api` pod is at 90% CPU while new pods sit at 5%** | **HTTP/2 gRPC connection pinning** through a standard Kubernetes L4 `ClusterIP` Service. | Point gRPC clients to the headless service (`sentinel-pdp-grpc-headless:8081`) with client-side round-robin, or route through an L7 proxy (Envoy / Istio / Linkerd). |
| **PostgreSQL `too many clients` or connection wait spikes during HPA scale-out** | Each new `authz-pdp-api` pod opens its own Npgsql connection pool. | Place **PgBouncer** in transaction pooling mode in front of PostgreSQL and cap `Maximum Pool Size` in the connection string. |
| **High p99 latency on `/can` with low PDP CPU, and Jaeger shows long `pip.hydrate` spans** | High L1/L2 cache miss rate hitting PostgreSQL for entity hydration. | Verify Redis connectivity (check `/api/v1/admin/health/components`), increase Redis `maxmemory`, and point `PostgresReadOnly` to a dedicated Read Replica. |
| **Slow Policy Publishes, What-If Replays, or Audit CSV/NDJSON Exports** | Heavy read/compile load on `authz-control-api` or PostgreSQL primary. | Scale `controlApi` to `3–4` replicas (`1.5–2 vCPU`, `1 GiB` RAM) and route read queries to a PostgreSQL Read Replica. |
| **Stale entities after external asset events; Kafka consumer lag climbing** | `authz-worker` cannot keep up with incoming Kafka topic throughput. | Increase Kafka topic partitions (e.g., `6` → `12`) and scale `worker.replicaCount` to match. |
| **Policy rollbacks take > 1 second instead of `< 50 ms`** | Redis Pub/Sub disconnected; PDP pods fell back to the 15-second PostgreSQL watermark polling loop. | Check Redis health/network ACLs and ensure `Redis__ChannelPrefix` (`sentinel:`) matches across `control-api` and `pdp-api`. |
| **Sidecar proxy adds latency across regions / high egress cost** | Remote gRPC calls from edge regions to a central PDP cluster. | Switch `sentinel-proxy` to **Embedded Cedar Edge Mode** (`pdp.mode: embedded`) so decisions run locally in RAM. |

---

## 4. Optimum Deployment Sizing Profiles

Choose the profile that matches your peak authorization QPS, tenant count, and SLA requirements.

| Metric / Component | **Starter (Dev / Small Prod)** | **Growth (SaaS Production)** | **Enterprise (High-Throughput)** | **Global Edge (Ultra-Low Latency)** |
| --- | --- | --- | --- | --- |
| **Target Peak QPS** | Up to `1,000 QPS` | `1,000 – 10,000 QPS` | `10,000 – 50,000+ QPS` | `50,000 – 500,000+ QPS` |
| **Apps / Sub-Tenants** | 1–10 apps / `<500` tenants | 10–50 apps / `<10k` tenants | 50–500 apps / `100k+` tenants | Global multi-region |
| **`authz-pdp-api`** | `2` pods (`250m` CPU / `256Mi`) | `3–10` pods HPA (`500m–2` CPU / `512Mi`) | `6–30` pods HPA (`1–2` CPU / `768Mi–1Gi`) | `6–20` central pods + **`sentinel-proxy` Embedded Edge Mode** |
| **`authz-control-api`** | `1–2` pods (`250m` CPU / `256Mi`) | `2–4` pods (`500m–1.5` CPU / `512Mi`) | `3–6` pods (`1–2` CPU / `1Gi`) | `3–6` pods (`1–2` CPU / `1Gi`) |
| **`authz-worker`** | `1` pod (`200m` CPU / `192Mi`) | `2` pods (`250m–1` CPU / `256Mi`) | `4–8` pods (`500m–1` CPU / `512Mi`) | `4–12` pods (match Kafka partitions) |
| **React Portals (each)** | `1` pod (`50m` CPU / `64Mi`) | `2` pods (`50m` CPU / `64Mi`) | `2` pods (`100m` CPU / `128Mi`) | `2` pods (`100m` CPU / `128Mi`) |
| **PostgreSQL** | 2 vCPU / 4 GB RAM | 4 vCPU / 16 GB + PgBouncer | 8+ vCPU / 32 GB Primary + 1–2 RO Replicas + PgBouncer | Managed Primary + Regional RO Replicas |
| **Redis** | 1 node (256 MB) | HA Primary/Replica (1 GB) | HA Sentinel / Cluster (2–4 GB) | Regional HA Redis |
| **Kafka** *(if used)* | Optional / Disabled | 3-broker KRaft (6 partitions) | 3–6 brokers (12+ partitions) | Regional or mirrored clusters |

### Ready-to-Use Helm Overrides

#### Growth Profile (`values-growth.yaml`)

```yaml
pdpApi:
  replicaCount: 3
  resources:
    requests: { cpu: "500m", memory: "512Mi" }
    limits:   { cpu: "2000m", memory: "768Mi" }
  autoscaling:
    enabled: true
    minReplicas: 3
    maxReplicas: 12
    targetCPUUtilizationPercentage: 65
  pdb:
    enabled: true
    minAvailable: 2

controlApi:
  replicaCount: 2
  resources:
    requests: { cpu: "500m", memory: "512Mi" }
    limits:   { cpu: "1500m", memory: "1Gi" }
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 4

worker:
  replicaCount: 2
  resources:
    requests: { cpu: "250m", memory: "256Mi" }
    limits:   { cpu: "1000m", memory: "512Mi" }
```

#### Enterprise High-Throughput Profile (`values-enterprise.yaml`)

```yaml
pdpApi:
  replicaCount: 6
  resources:
    requests: { cpu: "1000m", memory: "768Mi" }
    limits:   { cpu: "2000m", memory: "1Gi" }
  autoscaling:
    enabled: true
    minReplicas: 6
    maxReplicas: 30
    targetCPUUtilizationPercentage: 60
  pdb:
    enabled: true
    minAvailable: 4

controlApi:
  replicaCount: 3
  resources:
    requests: { cpu: "1000m", memory: "768Mi" }
    limits:   { cpu: "2000m", memory: "1Gi" }
  autoscaling:
    enabled: true
    minReplicas: 3
    maxReplicas: 6

worker:
  replicaCount: 6 # Align with Kafka topic partition count
  resources:
    requests: { cpu: "500m", memory: "384Mi" }
    limits:   { cpu: "1000m", memory: "512Mi" }
```

---

## 5. Quick Capacity Sizing Formulas

Use these rules of thumb when planning a new cluster before running load tests:

1. **PDP Pod Count (`authz-pdp-api`)**:
   - A single `1 vCPU` PDP pod comfortably sustains **~1,500–2,500 gRPC `/can` QPS** (or **~800–1,200 HTTP `/can` QPS**) with warm L1/L2 caches and typical Cedar policies.
   - Formula: `minReplicas = max(3, ceil(Peak_QPS / (1500 * 0.65)))` (keeps 35% CPU headroom for bursts and rolling upgrades).
2. **PDP Memory per Pod**:
   - Base `.NET 10` runtime + `libcedar`: **~120 MiB**.
   - Compiled policy bundles: **~0.5–2 MiB per active `(appId, policyId)`**.
   - L1 entity/decision cache: budget **~128–512 MiB** depending on active principal/resource working set.
3. **Database Connection Budget (PostgreSQL)**:
   - Without PgBouncer: `max_connections >= (pdpApi.maxReplicas + controlApi.maxReplicas + worker.replicaCount) * 20 + 50`.
   - **Recommended**: Deploy PgBouncer with `default_pool_size = 50–100` so PostgreSQL stays fast regardless of how far `pdpApi` autoscales.
4. **Audit Table Storage Growth**:
   - Each recorded decision/audit event is roughly **~1.2 KB** in PostgreSQL (including indexes).
   - At `1,000 QPS` with full decision auditing enabled, plan for **~100 GB/day** unless you enable PostgreSQL monthly/daily table partitioning and archive older partitions to object storage / SIEM via `/audit-trail/export`.
