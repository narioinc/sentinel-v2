---
id: ops-distroless-containers
title: Distroless Chiseled Containers
---

# Distroless Chiseled Containers & Image Optimization

:::info Sentinel OSS Only
All public Docker Hub images (`narioinc89/*`) are built strictly from **Sentinel Open Source Edition** (`-p:SentinelEdition=oss`). The `ee/` Enterprise directory is never copied into or compiled into public container images.
:::

All Sentinel v2 services are packaged as minimal, hardened, non-root containers optimized for fast Kubernetes HPA pull times and near-zero OS CVE surface area.

## Verified Production Image Sizes

| Image | Base Image | Verified Size | Runtime User | Key Contents |
| --- | --- | --- | --- | --- |
| `narioinc89/authz-api:2.5.0` | `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` | **~41 MB** | `1654` (non-root) | Compressed single-file `.NET 10` API + `libcedar` Rust FFI (no shell, no `curl`, no `librdkafka`) |
| `narioinc89/authz-worker:2.5.0` | `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` | **~63 MB** | `1654` (non-root) | Compressed single-file `.NET 10` Worker + isolated `Confluent.Kafka` (`librdkafka`) |
| `narioinc89/sentinel-proxy:2.5.0` | `gcr.io/distroless/cc-debian12:nonroot` | **~22 MB** | `65532` (non-root) | Optional zero-code Rust sidecar proxy with gRPC/HTTP PDP client, embedded Cedar edge mode, and OTel |
| `narioinc89/admin-portal:2.5.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~12 MB** | `101` (non-root) | Static React 19 Admin Portal + nginx `/api/`, `/swagger`, `/grpc-docs` reverse proxy |
| `narioinc89/policy-playground:2.5.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~12 MB** | `101` (non-root) | Static React 19 Policy Playground + nginx `/api/v1/playground/`, `/api/`, `/swagger`, `/grpc-docs` proxy |
| `narioinc89/docs-site:2.5.0` | `nginxinc/nginx-unprivileged:1.27-alpine-slim` | **~18 MB** | `101` (non-root) | Static Docusaurus documentation portal |

---

## `.NET 10` Container Hardening & Size Reduction Techniques

1. **Ubuntu Chiseled Distroless Base (`10.0-noble-chiseled`)**:
   * Contains only `glibc`, `libssl3`, `ca-certificates`, and non-root UID `1654` (~16 MB OS layer).
   * **Why `noble-chiseled` instead of Alpine (`musl`)**: `MonoCloud.Cedar` links against `glibc`, making `noble-chiseled` the smallest compatible distroless base.
   * Contains **no shell (`sh`/`bash`), no `apt`, and no `curl`**.
2. **`InvariantGlobalization=true`**: Removes ~28 MB of `libicu` locale tables.
3. **Target-RID Native Binary Pruning & Symbol Stripping**:
   * Publishes specifically for `-r linux-$TARGETARCH` and runs `strip --strip-unneeded` on native `.so` libraries during the SDK build stage.
4. **Isolated `librdkafka` Dependency**:
   * `Confluent.Kafka` lives exclusively in `Platform.Authz.Messaging.Kafka`, referenced **only** by `Platform.Authz.Worker`—keeping ~18 MB of native Kafka libraries completely out of `authz-api` pods.
5. **Partial IL Trimming + Compressed Single-File**:
   * Published with `PublishTrimmed=true`, `TrimMode=partial`, `PublishSingleFile=true`, `EnableCompressionInSingleFile=true`, `IncludeNativeLibrariesForSelfExtract=false` (compatible with Kubernetes `readOnlyRootFilesystem: true`), and `JsonSerializerIsReflectionEnabledByDefault=true`.
   * Explicit `<TrimmerRootAssembly>` preservation for `MonoCloud.Cedar`, `Dapper`, `Platform.Authz.Contracts`, `Platform.Authz.Domain`, and `Platform.Authz.Infrastructure`.
6. **Zero-`curl` Self-Healthcheck CLI Mode (`--healthcheck`)**:
   * Both `.NET` binaries accept `--healthcheck` (e.g., `["CMD", "/app/Platform.Authz.Api", "--healthcheck"]`), executing an internal `HttpClient` check against `http://127.0.0.1:8080/healthz/ready` without installing any OS tools.

## Standalone UI Nginx Reverse Proxy Templates

Both UI containers mount a template at `/etc/nginx/templates/default.conf.template` rendered on startup via `envsubst`:
* **`admin-portal`**: Uses `CONTROL_API_URL` to proxy `/api/`, `/swagger`, `/openapi`, and `/grpc-docs` to `control-svc:8080`.
* **`policy-playground`**: Uses `PDP_API_URL` for `/api/v1/playground/`, `/swagger`, `/openapi`, `/grpc-docs`, and `CONTROL_API_URL` for `/api/`.

---

## Multi-Architecture Support (`linux/amd64` + `linux/arm64` / AWS Graviton)

All 7 Sentinel v2 containers support both **`linux/amd64`** and **`linux/arm64`** (AWS Graviton2/3/4, Ampere Altra, and ARM64 Kubernetes nodes) with **zero code or Helm chart changes**:

- **Native FFI Libraries Included**: `MonoCloud.Cedar` bundles `runtimes/linux-arm64/native/libcedar_dotnet_ffi.so`, and `librdkafka.redist` (`authz-worker`) bundles `runtimes/linux-arm64/native/librdkafka.so`.
- **Fast Native Builds**: All `.NET` and Node.js UI Dockerfiles use `FROM --platform=$BUILDPLATFORM` for compilation stages, and `.github/workflows/release-images.yml` builds all 7 images natively on `ubuntu-latest` (`amd64`) and `ubuntu-24.04-arm` (`arm64`), smoke-tests Cedar evaluation on both architectures, and merges them into single OCI multi-arch manifest lists via `docker buildx imagetools create`.
- **Publishing a Multi-Arch Release**:
  - Push a version tag (`git tag v2.5.0 && git push origin v2.5.0`) or trigger **Release Multi-Arch Docker Images** via GitHub Actions `workflow_dispatch` (requires `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` repository secrets).
  - Or build locally with `docker buildx`:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -f src/Platform.Authz.Api/Dockerfile \
  -t narioinc89/authz-api:2.5.0 --push .
```
