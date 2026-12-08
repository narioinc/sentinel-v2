---
id: intro
slug: /
title: Sentinel Access Control (v2) Documentation
---

# Sentinel Access Control (v2)

![Sentinel — Multi-Tenant Cedar Authorization Platform](/img/sentinel-poster.jpg)

**Sentinel** is a multi-tenant, sub-millisecond Fine-Grained Authorization (FGA) platform built on **.NET 10** and **AWS Cedar** (`MonoCloud.Cedar` native Rust FFI), designed for external applications and Platform-as-a-Service (PaaS) ecosystems.

```mermaid
flowchart LR
    Dev["Application Developers"] -->|"Submit .cedarschema & .cedar DSL\nCall /can, /permissions, /explain"| PDP["Sentinel (.NET 10)"]
    Admin["Platform & Cloud Admins"] -->|"Helm BYOI / Docker Cluster\nInspect Versions & Instant Rollback"| PDP
    ExtSvc["External Applications & PaaS Services"] -->|"High-Throughput gRPC Check\n& Kafka Lifecycle Events"| PDP
```

## Choose Your Track

### [Developer Integration Guide](./developers/quickstart)
For application engineers registering their application on the platform, authoring **RBAC**, **ABAC**, **ReBAC**, or **hierarchical container** policies in Cedar, integrating `/can` and `/permissions` into backends/UIs, configuring **N:1 Multi-Tenant App Policy Profiles** with app-level (`_app`) shared entities/roles, editing and testing schemas + policies in the standalone **Developer Policy Playground**, generating schemas and policies from plain English, and enabling **App-to-App (M2M)** or **Temporary Just-in-Time (JIT)** roles.

### [Cloud & Platform Administrator Guide](./administrators/architecture-and-clustering)
For DevOps, SRE, and Platform Administrators deploying Sentinel v2 in **Kubernetes** (using the Bring-Your-Own-Infrastructure Helm chart with separate internal/developer UI exposure) or **Clustered Docker Compose**, operating the internal **Platform Administrator Portal** (Policy Profiles, instant rollbacks, App Tenants, **Global Audit Trail**, and **System Health Dashboard**), and maintaining distroless chiseled containers and SIEM audit pipelines.
