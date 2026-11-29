---
id: architecture-and-clustering
title: 1. Clustered Architecture & Workload Separation
---

# Clustered Architecture & High Availability

Sentinel RBAC v3 separates hot-path authorization checks from administrative compilation and background event processing so `/can` and `/permissions` maintain sub-millisecond p99 latency under scale.

```mermaid
flowchart TB
    Ingress["Ingress / Envoy L7 Gateway"]
    Ingress -->|"/authorize/*, /playground/*"| PDP["authz-pdp-api (3..30 Replicas)\nStateless Cedar Rust FFI + L1 Cache"]
    Ingress -->|"/admin/*, /policy-bundles*, /generate"| CTRL["authz-control-api (2..6 Replicas)\nVersioning, Rollback & AI Synthesis"]
    ExtSvc["External Apps & PaaS Services"] -->|"Headless gRPC Round-Robin"| PDP
    WORK["authz-worker (2..10 Replicas)\nKafka Projector, SKIP LOCKED Reaper, Audit"]

    PDP & CTRL & WORK --> PG[("PostgreSQL 16+ HA\n(Primary RW + Read Replicas RO)")]
    PDP & CTRL & WORK <--> Redis[("Redis HA\n(L2 HybridCache + Pub/Sub Bus)")]
    Kafka[["Apache Kafka (KRaft)"]] -.-> WORK
```

## Zero-Sticky-Session Clustering Guarantees
1. **Readiness-Gated Bundle Warmup**: New `authz-pdp-api` pods pre-compile active tenant policy bundles from PostgreSQL during `StartupWarmupHostedService` *before* `/healthz/ready` returns `200 OK`—preventing cold-start compilation spikes during HPA scale-out.
2. **Cluster-Wide Hot-Swap (`< 50 ms`)**: Policy publishes and rollbacks broadcast on Redis Pub/Sub (`rbac_v3:active-version-changed`). Every PDP pod updates its active `CompiledTenantPolicyBundle` pointer in memory, backed by a 15-second PostgreSQL watermark fallback loop if Redis transiently disconnects.
3. **Lock-Free Multi-Replica Workers**: Multiple `authz-worker` pods share Kafka topic partitions via consumer groups and claim expired temporary-role batches via PostgreSQL `FOR UPDATE SKIP LOCKED`—requiring zero leader-election locks.
4. **Headless gRPC Service Balancing**: `authz-pdp-grpc-headless` (`clusterIP: None`) allows internal gRPC clients (`dns:///authz-pdp-grpc-headless:8081`) to round-robin individual RPCs across all PDP pods rather than pinning HTTP/2 streams to one pod.
