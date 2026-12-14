---
id: enterprise-governance
title: Enterprise Governance & Cloud Operations for Agent Meshes
sidebar_label: Enterprise Governance & Admin
---

# Enterprise Governance & Cloud Administration for Sentinel Agent Mesh

While the core **Sentinel Agent Mesh** control plane, Cedar compiler, Admin Console UI, `sentinel-proxy` MCP/A2A support, and 5-SDK Delegation Chain helpers are **100% Open Source (OSS)**, running **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2)** layers automated compliance, human-in-the-loop governance, and SOC observability directly onto your Agent Mesh with zero reconfiguration.

---

## 1. 4-Eyes Policy Approval on Agent Mesh Publishes (EE)
When **4-Eyes Approval** is enabled on an application (`PUT /governance/settings`), clicking **Publish to Sentinel Policy Store** in the Agent Mesh tab does **not** immediately overwrite production:
- Sentinel compiles the Agent Mesh into a candidate Cedar Policy Version and submits an approval request (`Status: PendingApproval`).
- A second reviewer opens the **4-Eyes Visual Rule Diff** to verify every added/removed inter-agent edge and guardrail before approving live activation.

## 2. Human-in-the-Loop (HITL) via Self-Service JIT Break-Glass (EE)
For critical agent interfaces (such as `billing-agent/issue_refund` or `deploy-agent/promote_to_prod`), enable **Require HITL Approval** on the mesh rule:
1. Autonomous agent calls fail closed with JSON-RPC `-32003` when `hitl_approved == false`.
2. A developer or on-call engineer submits a time-boxed **JIT Break-Glass Request** in the Enterprise Suite tab with justification (e.g., `Ticket #INC-4021 — 15 min refund window`).
3. A second approver approves (4-Eyes self-approval lock prevents self-elevation), issuing an expiring grant with full audit provenance.

## 3. Pre-Activation Policy Guardrails & Test Suites (EE)
Attach automated Cedar **Policy Test Suites** (in Enterprise Suite → **Policy Guardrails**) to your Agent Mesh application so every mesh publish is verified against mandatory security invariants — for example:
- *"Assert `external-webhook-bot` is ALWAYS denied `invoke_tool` on `billing-agent/issue_refund`."*
- *"Assert cross-tenant `order_work` is ALWAYS denied."*

## 4. Real-Time SIEM & Webhook Streaming (EE)
Configure an HMAC-SHA256 signed SIEM sink (Splunk, Datadog, Sentinel/Log Analytics, or custom webhook) to alert SOC teams in real time whenever:
- An agent triggers a `mesh-guardrail-no-self-loops`, `mesh-guardrail-cross-tenant-isolation`, or `mesh-guardrail-untrusted-side-effects` denial.
- An agent is **Quarantined (`suspended`)** or a new Agent M2M Key is issued.

## 5. Blast-Radius & 90-Day Least-Privilege Analytics (EE)
Over time, multi-agent meshes accumulate stale permissions. Sentinel Enterprise's **Blast-Radius Analytics** inspects your published Agent Mesh policies and historical decision audit logs to surface:
- Over-privileged agents with wildcard (`*`) target access.
- Unused agent-to-agent edges that haven't been exercised in 90 days.

## 6. Deployment & Scaling Best Practices
- **Sidecar Topology**: Run `sentinel-proxy` as a Kubernetes Native Sidecar (`restartPolicy: Always` initContainer) inside each agent Pod, binding the agent container strictly to `127.0.0.1:8080` so no traffic can bypass the proxy.
- **Delegation Secret Rotation**: Mount `SENTINEL_DELEGATION_SECRET` from Kubernetes Secrets / External Secrets Operator / Vault across all `sentinel-proxy` sidecars and custom SDK agents in the same mesh.
- **Multi-Arch Support**: `sentinel-proxy` and Sentinel OSS API containers are published for both **`linux/amd64`** and **`linux/arm64` (AWS Graviton / Ampere)**.
