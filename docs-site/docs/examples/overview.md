---
id: overview
title: Real-World Authorization Examples
sidebar_label: Examples Overview
---

# Real-World Authorization Examples

This section provides **9 complete, industry-aligned Cedar authorization blueprints** demonstrating how Sentinel models complex RBAC, ABAC, multi-level entity hierarchies, `forbid` safety guardrails, separation of duties, temporal/context rules, and M2M isolation.

Every example includes:
- The **business & regulatory problem** being solved
- A **Mermaid entity & hierarchy diagram**
- A complete **Cedar Schema** and **Cedar Policy Set**
- A **line-by-line explanation** of how the policy maps to the requirement and how Cedar evaluates conflicts
- Runnable **`/authorize/can` & `/authorize/explain`** request/response samples

## Blueprint Directory

| Industry / Pattern | Key Authorization Concepts Demonstrated | Guide |
|---|---|---|
| **Enterprise Multi-Level Org** | 4-level hierarchy (`Org → BU → Dept → Team → Asset`), cascading `in` inheritance, archival `forbid` | [4-Level Hierarchical Organization](/examples/hierarchical-org-example) |
| **Banking & FinTech** | Maker-Checker 4-eyes separation of duties (`initiator != principal`), tiered dollar limits, MFA step-up, sanctions `forbid` | [Banking & FinTech (Wire Transfers)](/examples/fintech-wire-transfer-sod) |
| **Healthcare (HIPAA)** | Department isolation, restricted behavioral-health clearance, audited **Break-Glass** emergency read with export `forbid` | [Healthcare EHR & Break-Glass](/examples/healthcare-ehr-breakglass) |
| **Cloud & DevOps (IAM)** | Multi-account hierarchy, cost-center ABAC, **Production Change Freeze `forbid`** with Temporary JIT `IncidentResponder` override | [Cloud & DevOps (Change Freeze)](/examples/cloud-devops-change-freeze) |
| **E-Commerce & Marketplace** | Multi-vendor seller isolation, tiered support refund limits, chargeback dispute `forbid` | [E-Commerce & Marketplace](/examples/ecommerce-marketplace-vendors) |
| **Media, Publishing & DRM** | Geo-fenced `Set<String>` licensing (`contains`), epoch-based pre-release embargo lock, contractor master-download `forbid` | [Media, DRM & Embargoes](/examples/media-drm-embargo-licensing) |
| **Insurance & Claims** | State-licensed adjuster routing, dynamic per-user payout caps, conflict-of-interest & SIU fraud hold `forbid` | [Insurance Claims & Fraud Hold](/examples/insurance-claims-fraud-hold) |
| **Energy & IoT (OT)** | M2M `ServicePrincipal` telemetry vs. human `Operator` actuation, physical maintenance lockout & MFA `forbid` | [Energy & IoT (Smart Grid OT)](/examples/iot-smart-grid-ot-control) |
| **Legal & M&A Data Rooms** | Unbreakable **Ethical Wall (Chinese Wall)** `forbid` overriding `ManagingPartner`, watermarked bidder view-only, Attorneys-Eyes-Only | [Legal & M&A Ethical Walls](/examples/legal-ma-ethical-walls) |
