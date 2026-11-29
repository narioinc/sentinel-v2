---
id: kubernetes-helm-byoi
title: 2. Kubernetes & BYO-Infrastructure Helm Chart
---

# Deploying to Kubernetes (Bring-Your-Own-Infrastructure Helm Chart)

In cloud production environments, **PostgreSQL**, **Redis**, and **Apache Kafka** typically exist already as managed cloud services (AWS RDS/ElastiCache/MSK, Azure Database/Managed Redis, GCP CloudSQL/Memorystore) or shared cluster operators.

The `deploy/helm/rbac-v3` chart defaults `postgresql.enabled: false`, `redis.enabled: false`, and `kafka.enabled: false` so only the `.NET 10` and React pods are deployed by default, binding seamlessly to your existing infrastructure and Kubernetes `Secret`s.

## Production Installation Using Existing Cloud Infrastructure

Create a `prod-values.yaml` referencing your existing endpoints and Vault / ExternalSecrets Kubernetes `Secret`s:

```yaml
postgresql:
  enabled: false
externalPostgresql:
  existingSecret: "corp-rds-rbac-secret"
  readWriteConnectionKey: "conn-rw"
  readOnlyConnectionKey: "conn-ro"

redis:
  enabled: false
externalRedis:
  enabled: true
  channelPrefix: "rbac_v3:"
  existingSecret: "corp-elasticache-secret"
  connectionStringKey: "redis-conn"

kafka:
  enabled: false
externalKafka:
  enabled: true
  bootstrapServers: "kafka-bootstrap.messaging.svc.cluster.local:9092"
  topicAssetEvents: "platform.asset-management.lifecycle.v1"
  securityProtocol: "SASL_SSL"
  saslMechanism: "SCRAM-SHA-512"
  existingSecret: "corp-kafka-sasl-secret"

aiAuthoring:
  enabled: true
  endpoint: "https://ai-gateway.corp.internal/v1"
  modelId: "gpt-4o"
  existingSecret: "corp-ai-gateway-secret"
```

Install or upgrade the release:

```bash
helm upgrade --install sentinel-rbac ./deploy/helm/rbac-v3 \
  --namespace platform-authz \
  --create-namespace \
  -f prod-values.yaml
```

## Exposing the Two Standalone UI Apps

Because **Admin Portal** (`apps/admin-portal`) is internal-only and **Policy Playground** (`apps/policy-playground`) is developer-facing, the Helm chart deploys them as separate Deployments, Services, and optional Ingresses (`adminIngress` vs. `playgroundIngress`).

Both UI containers include built-in nginx `/api/` reverse-proxy templates automatically wired by the Helm chart (`CONTROL_API_URL` and `PDP_API_URL`), so they work seamlessly behind Ingress, LoadBalancer, or NodePort:

```yaml
adminUi:
  enabled: true
  replicaCount: 2
  serviceType: ClusterIP # or NodePort (with nodePort: 30080) for local Minikube checks

playgroundUi:
  enabled: true
  replicaCount: 2
  serviceType: ClusterIP # or NodePort (with nodePort: 30081) for local Minikube checks

adminIngress:
  enabled: true
  className: "internal-nginx"
  host: "admin.authz.internal"
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8,172.16.0.0/12"

playgroundIngress:
  enabled: true
  className: "external-nginx"
  host: "playground.authz.dev.platform.io"
```

## Optional Modes
* **REST-Only Entity Sync (No Kafka)**: Set `kafka.enabled: false` and `externalKafka.enabled: false`—`authz-worker` cleanly skips starting `KafkaAssetEventConsumer` and the System Health Dashboard reports Kafka as `Disabled`.
* **No Redis Mode**: Set `redis.enabled: false` and `externalRedis.enabled: false`—pods run with local L1 `HybridCache` and 15-second PostgreSQL active-version watermark polling.
* **Self-Contained Dev/Minikube Cluster**: Pass `--set postgresql.enabled=true --set redis.enabled=true --set kafka.enabled=false --set externalKafka.enabled=false --set aiAuthoring.enabled=false --set auth.enableDevHeaders=true --set adminUi.serviceType=NodePort --set adminUi.nodePort=30080 --set playgroundUi.serviceType=NodePort --set playgroundUi.nodePort=30081` to spin up a complete local preview in seconds.
