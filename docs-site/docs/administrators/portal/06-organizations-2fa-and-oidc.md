---
id: admin-portal-orgs-auth
title: Organizations, 2FA, Access Policies & OIDC SSO
---

# Organizations, Users, 2FA, Access Policies & Federated OIDC

:::info Edition Availability
- **Sentinel OSS**: Multi-org isolation, local accounts, TOTP 2FA, Sentinel Access Policies, and **Federated OIDC SSO**.
- **Sentinel Enterprise (`ee/`, BSL 1.1 → GPLv2 after 4 years)**: **Federated SAML 2.0 SSO**.
:::

Both the **Organization Admin Portal** (`apps/admin-portal`) and **Policy Playground** (`apps/policy-playground`) are protected by Sentinel's built-in multi-organization identity and access control system.

## Self-Service Registration & Multi-Org Isolation

* **Clean Login / Register Flow**: Unauthenticated users see a standard **Sign In** screen (Email or User ID + Password, optional Federated SSO buttons, and **Register**).
* **2-Step Registration**: Clicking **Register** collects Email, User ID, Full Name, and Password (Step 1), then Organization Name (Step 2), silently creating a dedicated `SentinelOrganization`, seeding its default Developer Access Policy, and signing the user in as an **`Admin`**.
* **Strict Organization Isolation**: Every application (`apps.org_id`), user, Sentinel Access Policy, OIDC provider, and audit log is strictly isolated by `org_id` across **all HTTP and gRPC endpoints**. Cross-organization access returns `403 Cross-Organization Access Denied` (`PermissionDenied` on gRPC).
* **Demo Seed Account (`SeedDemoData=true`)**: When demo seeding is enabled, the 4 sample applications (`app_brand_dam`, `app_grid_telemetry`, `app_global_corp_hierarchy`, `app_media_vault`) are owned by the `sentinelmock` organization (`sentinelmock` / `sentinelmock@example.com` / `password`). Newly registered organizations start cleanly with `0` apps.

## Unified Roles & Sentinel Access Policies

| Role | Scope | Capabilities |
|---|---|---|
| **`Admin`** | Entire Organization (`org_id`) | Register & manage apps, manage org users (Admins & Developers), manage Sentinel Access Policies, configure Federated OIDC providers, view org-scoped Audit Trail, full Policy Playground access. |
| **`Developer`** | Assigned Apps (`assignedAppIds`) | Read-only view of assigned apps; all actions on policies, versions, activations/rollbacks, tenants, entities, JIT roles, audit, keys, and Playground are governed by **Admin-managed Sentinel Access Policies** (fail-closed Resource × Action statements). |

## Optional Two-Factor Authentication (TOTP)

* Any user can enroll an authenticator app (Google Authenticator, Authy, 1Password, Microsoft Authenticator) from the **Security & 2FA** modal in the header.
* Displays both a **QR code** and a **manual Base32 secret key** (`POST /api/v1/auth/2fa/enroll`), confirms with a 6-digit RFC 6238 code (`POST /api/v1/auth/2fa/confirm`), and issues **8 single-use recovery codes**.
* Org Admins can reset a locked-out user's 2FA via `POST /api/v1/org/users/{userId}/reset-2fa` (strictly scoped to users within their own org).

## Federated OIDC / OAuth SSO

* Org Admins can onboard external Identity Providers (**Okta**, **Microsoft Entra ID / Azure B2C**, **AWS Cognito**, or any standard OIDC Discovery provider) under **Organization & Access → Federated OIDC SSO**.
* Supports Authorization Code + PKCE, encrypted client secret storage, optional JIT developer provisioning, and IdP group-to-Sentinel Role / App / Access Policy mapping.
* Authentication is delegated to the external IdP, while **authorization remains enforced by Sentinel's Resource × Action Access Policies**.
