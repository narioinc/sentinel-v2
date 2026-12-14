---
id: overview
title: Agent Mesh Examples & Walkthroughs
sidebar_label: Overview
---

# Sentinel Agent Mesh: Real-Life Examples & Walkthroughs

Each walkthrough below gives you a **complete, reproducible multi-agent scenario** — including exact **agent registration settings**, **rules & guardrails**, **auto-compiled Cedar policies**, **copy-pasteable test commands**, and **exact expected outputs** so you know precisely what Sentinel enforces at every step.

---

## Available Walkthroughs

| Example | Scenario & Agents | Key Protocols & Boundaries |
| :--- | :--- | :--- |
| [**1. AI Customer Support Mesh (HITL Refund Gate)**](./customer-support-hitl-refund) | `support-orchestrator` → `research-agent` (A2A) + `billing-agent` (MCP) + `external-webhook-bot` (untrusted) | Workflow-scoped A2A dispatch, Human-in-the-Loop (`hitl_approved`) refund gate, cross-tenant isolation, untrusted side-effects block |
| [**2. Autonomous DevOps & Release Pipeline (AGY / Cline / Codex)**](./autonomous-devops-release-pipeline) | `cline-dev` / `antigravity-swe` → `ci-test-agent` (MCP) → `deploy-agent` (MCP) | Zero-code IDE/CLI agent MCP gateway, staging vs. production HITL separation, prompt-injection defense, max depth & loop blocking |
| [**3. Multi-Tenant Partner Sandbox & Emergency Quarantine**](./partner-fulfillment-sandbox-quarantine) | `partner-order-bot` (external) + `tenant-orchestrator` → `fulfillment-agent` (A2A) → `warehouse-mcp` (MCP) | Strict multi-tenant isolation, signed `X-Sentinel-Delegation` verification, 1-click Emergency Quarantine (`suspended`) & instant reactivation |

---

## Prerequisites to Run Any Walkthrough

1. A running Sentinel v2 instance (local `dotnet run`, Docker Compose, or Kubernetes/Minikube) on `http://localhost:8080`.
2. An Admin API Key (`export ADMIN_KEY=...`) or an authenticated Admin Console session.
3. Optional: **Admin Console → Agent Mesh** tab open in your browser so you can watch the **Topology Graph**, **Rules & Guardrails**, and **Call Simulator** update live as you run the commands.
