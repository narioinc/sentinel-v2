---
id: intro
slug: /
title: Sentinel RBAC v3 Documentation
---

# Sentinel Authorization Platform

![Sentinel — Multi-Tenant Cedar Authorization Platform](/img/sentinel-poster.jpg)

**Sentinel** is a multi-tenant, sub-millisecond Fine-Grained Authorization (FGA) platform built on **.NET 10** and **AWS Cedar** (`MonoCloud.Cedar` native Rust FFI), designed for Platform-as-a-Service (PaaS) ecosystems consuming shared **Asset Management Services**.

```mermaid
flowchart LR
    Dev["Application Developers"] -->|"Submit .cedarschema & .cedar DSL\nCall /can, /permissions, /explain"| PDP["Sentinel RBAC v3 (.NET 10)"]
    Admin["Platform & Cloud Admins"] -->|"Helm BYOI / Docker Cluster\nInspect Versions & Instant Rollback"| PDP
    AssetSvc["Asset Management Services"] -->|"High-Throughput gRPC Check\n& Kafka Lifecycle Events"| PDP
```

## Choose Your Track

### 1. [Developer Integration Guide](./developers/quickstart)
For application engineers registering their application on the platform, authoring **RBAC**, **ABAC**, or **hierarchical container** policies in Cedar, integrating `/can` and `/permissions` into backends/UIs, configuring **N:1 Multi-Tenant App Policy Profiles** with app-level (`_app`) shared entities/roles, editing and testing schemas + policies in the standalone **Developer Policy Playground**, generating schemas and policies from plain English, and enabling **App-to-App (M2M)** or **Temporary Just-in-Time (JIT)** roles.

### 2. [Cloud & Platform Administrator Guide](./administrators/architecture-and-clustering)
For DevOps, SRE, and Platform Administrators deploying Sentinel RBAC v3 in **Kubernetes** (using the Bring-Your-Own-Infrastructure Helm chart with separate internal/developer UI exposure) or **Clustered Docker Compose**, operating the internal **Platform Administrator Portal** (Policy Profiles, instant rollbacks, App Tenants, **Global Audit Trail**, and **System Health Dashboard**), and maintaining distroless chiseled containers and SIEM audit pipelines.
