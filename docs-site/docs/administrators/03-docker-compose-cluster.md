---
id: docker-compose-cluster
title: 3. Clustered Docker Compose Deployment
---

# Running Clustered Docker Compose (Multi-Replica HA)

For on-premises deployments, staging environments, or local HA cluster testing, `deploy/docker-compose/docker-compose.cluster.yml` launches the full clustered stack behind an **Envoy L7 HTTP & gRPC load balancer** with **native 3-node Apache Kafka (KRaft — ZooKeeper-less)**:

| Service | Replicas | Exposed Host Port / Role |
| :--- | :--- | :--- |
| `gateway` (Envoy Proxy) | 1 | `:8080` (REST API), `:8081` (gRPC), `:3000` (Admin UI), `:3001` (Playground UI) |
| `authz-pdp-api` | **3** | Stateless Cedar PDP replicas (`/can`, `/permissions`, `/explain`, `/playground`) |
| `authz-control-api` | **2** | Control Plane, Versioning/Rollback & NL-to-Cedar API replicas |
| `authz-worker` | **2** | Partition-balanced Kafka consumer + `SKIP LOCKED` role reaper + Audit writer |
| `platform-admin-portal` | **2** | React 19 Platform Administrator Console |
| `policy-playground` | **2** | React 19 Developer Policy Playground |
| `postgres-primary` + `pgbouncer` | 1 + 1 | PostgreSQL 16 + transaction-mode connection pooling |
| `redis-primary` + `redis-replica` | 1 + 1 | L2 `HybridCache` + Pub/Sub active-version broadcast bus |
| `kafka-1`, `kafka-2`, `kafka-3` | **3** | Native `apache/kafka:3.9.0` KRaft quorum (`replication.factor=3`, `min.insync.replicas=2`) |

## Launch Commands

```bash
export PG_PASS="change-me-strong-password"
docker compose -f deploy/docker-compose/docker-compose.cluster.yml up -d --build

# Verify replica health
docker compose -f deploy/docker-compose/docker-compose.cluster.yml ps
```

Scale PDP replicas dynamically on the fly without downtime:

```bash
docker compose -f deploy/docker-compose/docker-compose.cluster.yml up -d --scale authz-pdp-api=5 --no-recreate
```
