---
id: overview-and-onboarding
title: Console Overview, Sign In & Optional MFA Onboarding
sidebar_label: Overview, Sign In & MFA
---

# Console Overview, Sign In & Optional MFA Onboarding

Sentinel provides two dedicated web consoles for application teams:
1. **Organization Admin & Developer Portal** (`apps/admin-portal`, default `:8090`) — Manage your organization, users, Sentinel Access Policies, Federated OIDC SSO, registered applications, Cedar policy versions, sub-tenants, PIP entities, M2M/JIT roles, scoped API keys, and org-scoped audit logs.
2. **Developer Policy Playground** (`apps/policy-playground`, default `:8091`) — Interactive 3-pane Cedar sandbox with live AST Decision Tree visualization and Plain-English-to-Cedar AI policy generation.

*(Cluster operators also have a separate, infrastructure-only **Service Admin Portal** on `:8092` authenticated via `X-Platform-Admin-Key` for Service Health, Global Audit Trail, and OpenTelemetry/Jaeger diagnostics.)*

---

## Signing In & Self-Service Registration

![Sentinel Organization Admin Portal Sign In](/img/console/01-login-signin.png)

### How End Users Sign In
1. Navigate to the **Organization Admin Portal** (or **Policy Playground** — both share the same `HttpOnly` session cookie on the same domain).
2. Enter your **Username or Email** and **Password** and click **Sign In**.
3. If your organization has configured **Federated OIDC SSO** (Okta, Microsoft Entra ID, AWS Cognito), click **Sign in with SSO** to authenticate via your corporate identity provider.
4. If **TOTP 2FA** is enabled on your account, you will be prompted for your 6-digit authenticator code (or one of your single-use 64-bit recovery codes).

### How New Teams Onboard (2-Step Registration + Optional MFA)
1. Click **Register** on the Sign In screen.
2. **Step 1 — Account & Silent Organization Creation**: Enter your username, email, display name, and password (minimum 8 characters). Sentinel automatically creates a brand-new, strictly isolated **Organization** (`org_...`), makes you its initial **`Admin`**, and seeds a default **Developer Access Policy**. New organizations start cleanly with **0 applications** — you never see another organization's apps, users, or audit logs.
3. **Step 2 — Optional MFA Setup**: Immediately after registration, Sentinel offers an optional **Enable Two-Factor Authentication (2FA)** step:
   - Click **Skip for Now** to enter the console immediately (you can enable 2FA at any time later via the **Security / 2FA** button in the top navigation bar).
   - Click **Enable 2FA** to display a scannable **QR code** (compatible with Google Authenticator, 1Password, Authy, and Microsoft Authenticator) alongside a copyable **Manual Base32 Key**.
   - Enter the 6-digit code from your authenticator app to confirm enrollment.
   - Sentinel displays **8 single-use recovery keys** with one-click **Copy** and **Download Keys (.txt)** buttons so you can archive them safely before clicking **Continue to Console**.

---

## User Roles & Strict Organization Isolation

| Role | What They Can See & Do in the Console |
|---|---|
| **`Admin`** | Full governance within their own organization: register applications, publish/activate/rollback policies, enable/disable **4-Eyes Policy Approval**, manage sub-tenants, PIP entities, M2M/JIT roles, App API Keys, invite/manage org users, edit **Sentinel Access Policies**, configure **Federated OIDC SSO**, and inspect the **Org Audit Trail**. |
| **`Developer`** | Scoped strictly to **their assigned applications** and governed by their effective **Sentinel Access Policy** (Resource × Action rules for `policies`, `tenants`, `entities`, `roles`, `keys`, `audit`, `playground`). Cannot access Organization User Management, OIDC SSO, or another team's apps. |

### Managing Your Own Security Later
At any time after signing in, click your user badge / **Security** icon in the top header to open the **User Security Modal**:
- Enable TOTP 2FA (QR code + 6-digit verification + **Download Keys (.txt)**)
- View whether 2FA is active or disable it with your password/code
- Sign out cleanly (revokes the session cookie across both the Admin Portal and Policy Playground)
