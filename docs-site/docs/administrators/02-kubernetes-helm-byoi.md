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

## Optional Modes
* **REST-Only Entity Sync (No Kafka)**: Set `kafka.enabled: false` and `externalKafka.enabled: false`—`authz-worker` cleanly skips starting `KafkaAssetEventConsumer`.
* **No Redis Mode**: Set `redis.enabled: false` and `externalRedis.enabled: false`—pods run with local L1 `HybridCache` and 15-second PostgreSQL active-version watermark polling.
* **Self-Contained Dev/Preview Namespace**: Pass `--set postgresql.enabled=true --set redis.enabled=true --set kafka.enabled=true` to provision in-cluster subchart dependencies automatically.
