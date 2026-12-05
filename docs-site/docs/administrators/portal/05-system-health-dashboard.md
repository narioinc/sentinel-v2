---
id: admin-portal-system-health
title: Service Admin Portal & System Health
---

# Sentinel Service Admin Portal (System Health, Global Audit & OpenTelemetry)

The **System Health** dashboard lives in the dedicated **Sentinel Service Admin Portal** (`apps/service-admin-portal`, exposed separately from the customer Organization Admin Portal) so cluster telemetry is never exposed to end-user organization admins.

* Authenticated exclusively via **`X-Platform-Admin-Key`** (`credentials: "omit"`).
* End-user `UserSession` callers receive **`403 Forbidden`** on `GET /api/v1/admin/health/components`, `GET /api/v1/admin/telemetry/otel`, and gRPC `AuthzAdmin.GetSystemHealth`.
* Includes three operator tabs: **Service Health**, **Global Audit Trail**, and **OpenTelemetry** (Jaeger-backed multi-service trace & span explorer).

![Service Admin Portal — System Health Dashboard](/img/admin-system-health.png)

---

## UI Elements & Administrator Capabilities

| UI Element | Location | What the Administrator Can Do | Backing API |
| --- | --- | --- | --- |
| **Overall Status Banner** | Top header card | Displays aggregated health (`Healthy`, `Degraded`, or `Unhealthy`) alongside the last probe timestamp (`checkedAtUtc`). | `GET /api/v1/admin/health/components` |
| **Auto-Refresh (10s)** toggle & **Refresh Now** button | Top-right controls | Enables continuous 10-second live health polling or forces an immediate on-demand probe across all dependencies. | `GET /api/v1/admin/health/components` |
| **Runtime & Cedar Telemetry Strip** | Below banner | Shows **Server Role** (`ControlPlane` / `DataPlane` / `All`), **`.NET` Runtime Version** (e.g., `.NET 10.0.15`), **Cedar Language Version** (`4.0`), **Process Uptime**, **Working Set Memory (`MB`)**, **Registered Apps Count**, and **Warm Compiled Bundles Count**. | Top-level `SystemHealthDashboardDto` fields |
| **Component Health Cards** (6 cards) | 2-column grid | Displays individual status badges (`Healthy` green, `Degraded` amber, `Disabled` slate, `Unhealthy` red), live **probe latency (`ms`)**, human-readable diagnostic summary, and key-value metadata tags for each subsystem. | `components[]` |

---

## Component Probes Explained

| Component Card | Category | Active Probe Performed | Status Meaning |
| --- | --- | --- | --- |
| **Cedar Policy Engine (`MonoCloud.Cedar`)** | `Engine` | Calls native Rust FFI (`GetCedarLangVersion()` + live self-test evaluation) and reports warm bundle count. | `Unhealthy` if native `libcedar` FFI fails to load. |
| **PostgreSQL 16+ / In-Memory Store** | `Database` | Executes `SELECT 1` on the RW/RO `NpgsqlDataSource` pool (or verifies in-memory store in local mode). | `Unhealthy` if PostgreSQL is unreachable or credentials fail. |
| **Redis L2 HybridCache & Pub/Sub** | `Cache` | Sends a live `PING` over `StackExchange.Redis` and reports round-trip latency and channel prefix. | `Disabled` when running in DB-polling-only mode; `Degraded` if Redis is configured but disconnected. |
| **Apache Kafka (Asset Event Stream)** | `Messaging` | Reports Kafka consumer configuration (`BootstrapServers`, `ConsumerGroup`). | `Disabled` when entities are synced via REST `PUT /entities` only; `Healthy` when enabled. |
| **AI NL-to-Cedar Synthesis Engine** | `AI` | Checks whether an external `IChatClient` LLM endpoint is configured or whether the offline deterministic synthesizer is active. | `Healthy` in both `ExternalLLM` and `DeterministicOffline` modes. |
| **Async Audit Trail Pipeline** | `Pipeline` | Inspects `ChannelAuditSink` total recorded count and live queue depth. | `Degraded` if queue backlog spikes (indicating slow PostgreSQL writes). |
