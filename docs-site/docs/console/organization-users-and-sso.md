---
id: organization-users-and-sso
title: Organization Governance, Access Policies & Federated OIDC SSO
sidebar_label: Org Users, Access Policies & SSO
---

# Organization Governance: Users, Sentinel Access Policies & Federated OIDC SSO

Click **Organization** in the top navigation bar (`Admin` role only) to govern who belongs to your organization, what Developers are allowed to do inside Sentinel, and how corporate SSO connects.

![Organization Users, Sentinel Access Policies and Federated OIDC SSO](/img/console/06-org-users-access-policies.png)

---

## 1. Managing Organization Users

### How Admins Onboard & Govern Team Members
1. **Create / Invite a User**:
   - Click **+ Add User**, enter `userId`, `email`, `displayName`, and choose role **`Admin`** or **`Developer`**.
   - For **`Developer`** users, select the **Assigned Applications** they are allowed to access (strictly enforced across both HTTP and gRPC APIs — Developers receive `403 Forbidden` if they attempt to touch an unassigned app).
   - Assign a **Sentinel Access Policy** (defaults to your organization's default Developer Access Policy).
2. **Enforce or Reset 2FA**:
   - View at a glance which users have **2FA Enabled**.
   - If a team member loses their authenticator device and recovery codes, click **Reset 2FA** to clear their TOTP secret safely (scoped strictly to your own organization).
3. **Disable / Remove Users**:
   - Revoke a user's access immediately without affecting other organizations.

---

## 2. Sentinel Access Policies (Fine-Grained Developer Permissions)

Rather than giving every developer all-or-nothing access, **Sentinel Access Policies** let Org Admins define reusable, fail-closed `Resource × Action` permission profiles:

| Resource | Available Actions | Example Use Case |
|---|---|---|
| `policies` | `read`, `write`, `activate` | Allow developers to publish draft versions (`write`) and inspect diffs (`read`), while reserving production `activate` for Lead Engineers/Admins. |
| `tenants` | `read`, `write` | Let support engineers inspect sub-tenant assignments (`read`) without modifying production tenant profiles. |
| `entities` | `read`, `write` | Allow data engineers to sync PIP entities (`write`). |
| `roles` | `read`, `write` | Allow SRE leads to grant temporary JIT roles (`write`). |
| `keys` | `read`, `write`, `revoke` | Restrict API key creation/revocation to security engineers. |
| `audit` | `read` | Grant read-only audit access to compliance analysts. |
| `playground` | `evaluate`, `generate` | Control access to the Policy Playground evaluator and AI Plain-English-to-Cedar generator. |

---

## 3. Federated OIDC SSO (Okta, Microsoft Entra ID, AWS Cognito)

Under the **Federated OIDC SSO** sub-tab:
1. Click **+ Add OIDC Provider** and enter a display name, **Issuer URL** (`https://...`), **Client ID**, **Client Secret**, and optional **Allowed Email Domains** (e.g. `acme.com`).
2. Sentinel validates the OIDC discovery document (`/.well-known/openid-configuration`) with strict **SSRF protection** (blocking loopback/private-network/metadata IPs) and cryptographically verifies `id_token` signatures against the provider's JWKS (`iss`, `aud`, `exp`, `nonce`) on every login.
3. Once enabled, users from your organization see a **Sign in with SSO** button on the login screen and are automatically matched to their organization account by verified email.
