---
id: kubernetes-helm-byoi
title: Kubernetes & BYO-Infrastructure Helm Chart
---

# Deploying to Kubernetes (Bring-Your-Own-Infrastructure Helm Chart)

Pre-built, hardened distroless container images are published on **Docker Hub** under **`narioinc89`** (configured as the default `image.repositoryPrefix` in `deploy/helm/sentinel/values.yaml`). Every image is a **multi-architecture manifest (`linux/amd64` + `linux/arm64`)**, so **AWS Graviton**, Ampere, and x86_64 Kubernetes nodes automatically pull the native binary with zero chart changes:

| Component | Published Docker Hub Image | Size |
| --- | --- | --- |
| **Control Plane & Data Plane API** | `narioinc89/authz-api:2.5.0` | ~41 MB |
| **Background Worker** | `narioinc89/authz-worker:2.5.0` | ~63 MB |
| **Optional Rust Sidecar Proxy** | `narioinc89/sentinel-proxy:2.5.0` | ~22 MB |
| **Org Admin & Developer Portal UI** | `narioinc89/admin-portal:2.5.0` | ~12 MB |
| **Developer Policy Playground UI** | `narioinc89/policy-playground:2.5.0` | ~12 MB |
| **Service Operator Admin Portal UI** | `narioinc89/service-admin-portal:2.5.0` | ~12 MB |
| **Documentation Site** | `narioinc89/docs-site:2.5.0` | ~18 MB |

In cloud production environments, **PostgreSQL**, **Redis**, and **Apache Kafka** typically exist already as managed cloud services (AWS RDS/ElastiCache/MSK, Azure Database/Managed Redis, GCP CloudSQL/Memorystore) or shared cluster operators.

The `deploy/helm/sentinel` chart defaults `postgresql.enabled: false`, `redis.enabled: false`, and `kafka.enabled: false` so only the `.NET 10` and React pods are deployed by default, binding seamlessly to your existing infrastructure and Kubernetes `Secret`s.

## Quickstart Deployment (Self-Contained Dev / Minikube Cluster)

To evaluate Sentinel on any Kubernetes cluster (Minikube, Kind, EKS, AKS, GKE) without setting up external databases first, save the following `values-quickstart.yaml`:

```yaml
image:
  repositoryPrefix: "narioinc89"
  tag: "1.0.0"

postgresql:
  enabled: true
redis:
  enabled: true
externalRedis:
  enabled: false
kafka:
  enabled: false
externalKafka:
  enabled: false
aiAuthoring:
  enabled: false

auth:
  enableDevHeaders: true # Auto-generates a random 32-char admin key inside a K8s Secret

pdpApi:
  replicaCount: 2
  autoscaling: { enabled: false }
  pdb: { enabled: false }
controlApi:
  replicaCount: 1
worker:
  replicaCount: 1

adminUi:
  enabled: true
  replicaCount: 1
  serviceType: ClusterIP # Change to NodePort (nodePort: 30080) for direct Minikube access
playgroundUi:
  enabled: true
  replicaCount: 1
  serviceType: ClusterIP # Change to NodePort (nodePort: 30081) for direct Minikube access
```

Install the chart and verify all pods are ready:

```bash
helm upgrade --install sentinel ./deploy/helm/sentinel \
  --namespace sentinel --create-namespace \
  -f values-quickstart.yaml \
  --wait --timeout 180s

kubectl -n sentinel get pods,svc
```

Expose both UIs locally via `kubectl port-forward`:

```bash
kubectl -n sentinel port-forward svc/sentinel-admin-ui-svc 8080:8080
kubectl -n sentinel port-forward svc/sentinel-playground-ui-svc 8081:8080
```

* **Internal Admin Portal**: `http://localhost:8080` (Control Plane Swagger UI: `http://localhost:8080/swagger`)
* **Developer Policy Playground**: `http://localhost:8081` (Data Plane Swagger UI: `/swagger`, gRPC Reference: `/grpc-docs`)

## Production Installation Using Existing Cloud Infrastructure

Create a `prod-values.yaml` referencing your existing endpoints and Vault / ExternalSecrets Kubernetes `Secret`s:

```yaml
image:
  repositoryPrefix: "narioinc89"
  tag: "1.0.0"

auth:
  enableDevHeaders: false
  authority: "https://idp.corp.internal"
  audience: "sentinel-v2"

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
  channelPrefix: "sentinel:"
  existingSecret: "corp-elasticache-secret"
  connectionStringKey: "redis-conn"

kafka:
  enabled: false
externalKafka:
  enabled: true
  bootstrapServers: "kafka-bootstrap.messaging.svc.cluster.local:9092"
  topicAssetEvents: "platform.entities.lifecycle.v1"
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
helm upgrade --install sentinel ./deploy/helm/sentinel \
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
