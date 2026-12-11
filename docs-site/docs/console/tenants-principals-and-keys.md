---
id: tenants-principals-and-keys
title: Multi-Tenant Profiles, PIP Entities, M2M/JIT Roles & API Keys
sidebar_label: Tenants, Principals & API Keys
---

# Multi-Tenant Profiles, PIP Entities, M2M/JIT Roles & API Keys

:::info Edition Availability
- **Sentinel OSS**: Sub-Tenants & N:1 Policy Profiles, PIP Entities, M2M & Temporary JIT Roles, and Scoped App API Keys.
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: Automated **SCIM 2.0 User & Group Provisioning** (`/scim/v2/Users`, `/scim/v2/Groups`).
:::

Inside any selected application, the top sub-navigation provides three dedicated operational tabs alongside **Policy Versions & Rollback**: **Tenants & Policy Profiles**, **Principals, M2M & JIT Roles**, and **App API Keys**.

---

## 1. Tenants & N:1 Policy Profiles

![Multi-Tenant Sub-Tenants and N:1 Policy Profiles](/img/console/03-tenants-policy-profiles.png)

Use this tab when a single SaaS application serves many customer tenants (`AppTenant`) that share a small number of reusable Cedar policy profiles (N:1 assignment):

### How End Users Use This Tab
1. **Create Named Policy Profiles**: Click **+ New Policy Profile** (e.g. `enterprise-readonly`) to define an alternate Cedar policy set under the same application namespace.
2. **Register a Sub-Tenant**: Click **+ Register Tenant**, enter `tenantId` (e.g. `acme_corp`), display name, and select which Policy Profile it should evaluate against.
3. **Version Pinning & Canary Rollouts**:
   - Leave **Pinned Version** blank to track the profile's latest active version automatically.
   - Or pin a specific enterprise customer to a frozen version (e.g. `v1`) while rolling out `v2` to other tenants.
4. **Fail-Closed Tenant Suspension**:
   - Set a tenant's status to **`Suspended`** to immediately deny all runtime `/authorize/can` calls for that tenant across all PDP pods without deleting its entities or history.

---

## 2. PIP Entities, M2M Service Principals & Temporary JIT Roles

![PIP Entities, M2M Service Principals and Temporary JIT Roles](/img/console/04-principals-m2m-jit.png)

This tab manages the runtime Policy Information Point (PIP) graph that Sentinel hydrates on every authorization check:

### How End Users Use This Tab
- **PIP Entity Graph**: Inspect synced entities (`Asset`, `Folder`, `User`, `Role`, etc.), their parent hierarchies, and JSON attributes (both app-wide `_app` shared entities and tenant-scoped entities).
- **M2M Service Principals**: Register non-human OAuth2 `client_id`s (daemons, CI pipelines, cross-app microservices) mapped to a Cedar `ServicePrincipal` or `ExternalApp` entity so backend services authorize cleanly without human user tokens.
- **Permanent & Temporary JIT Role Grants**:
  1. **Permanent Role**: Grant a role (e.g. `Editor` or `Viewer`) to any principal (`User::"alice"`).
  2. **Temporary JIT Role**: Grant an elevated role (e.g. `Publisher` or `IncidentResponder`) with an explicit **Duration / Expiration timestamp** and audit **Reason** (e.g. *"INC-4419 emergency fix"*). Sentinel enforces expiration at **wall-clock microsecond precision (`0 ms` stale window)** and automatically reaps expired grants in the background worker.
  3. **Instant Revocation**: Click **Revoke** on any active grant to remove access immediately across all clustered PDP pods.

---

## 3. Scoped App API Keys, Fine-Grained Key Policies & BYOK

![Scoped App API Keys, Fine-Grained Key Policies and BYOK](/img/console/05-app-api-keys-byok.png)

Applications, SDKs, CI pipelines, and `sentinel-proxy` sidecars authenticate to Sentinel using **Scoped App API Keys** (`X-API-Key: snt_live_...`) rather than admin credentials.

### How End Users Use This Tab
1. **Create a Scoped API Key**:
   - Click **+ Create API Key**, give it a descriptive name (e.g. `dam-sidecar-proxy-prod`), and select its **Fine-Grained Key Policy** statements (e.g. allow only `authorize:check` — preventing a compromised sidecar from ever modifying policies or reading audit logs!).
   - Copy the generated plaintext key immediately — Sentinel stores only its cryptographic hash and never displays the plaintext again.
2. **Bring-Your-Own-Key (BYOK)**:
   - Click **Register External Key (BYOK)** to bind an existing enterprise secret/token (stored in AWS Secrets Manager, Vault, or Key Vault) to a Sentinel Key Policy without rotating existing client credentials.
3. **Edit Policy / Revoke**:
   - Update a key's allowed `Resource × Action` policy statements in place without rotating the key.
   - Click **Revoke** to invalidate a key immediately.
