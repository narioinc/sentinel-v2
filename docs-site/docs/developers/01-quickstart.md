---
id: quickstart
title: 1. Onboarding & Quickstart
---

# Application Onboarding & Quickstart

Every application consuming the underlying Asset Management Services owns a completely isolated **Application ID (`appId`)** and **Cedar Namespace** (`namespace YourApp { ... }`). Policies, entities, roles, and versions belonging to your application never collide with or impact other applications on the platform.

## Step 1: Register Your Application
A Platform Administrator registers your application via the **Platform Admin Portal** (`http://localhost:3000`) or via REST:

```bash
curl -X POST http://localhost:8080/api/v1/admin/apps \
  -H "Content-Type: application/json" \
  -H "X-Platform-Admin-Key: dev-platform-admin-key" \
  -d '{
    "appId": "app_contract_vault",
    "namespace": "ContractVaultApp",
    "displayName": "Enterprise Contract Vault",
    "description": "RBAC + Department ABAC over legal asset contracts"
  }'
```

## Step 2: Publish Your Policy Bundle (API-Managed Versioning)
Submit your `.cedarschema` and `.cedar` policies to `POST /api/v1/apps/{appId}/policy-bundles`.

:::important API-Owned Versioning
Never include a version number in your request payload. Sentinel RBAC v3 atomically validates your schema/policies, runs any embedded pre-flight `assertions`, allocates the next monotonic version (`v1`, `v2`, ...), and activates it across all pods within `< 50 ms`.
:::

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_contract_vault/policy-bundles \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_contract_vault" \
  -d '{
    "changeNotes": "Initial Paralegal and Counsel policy bundle",
    "schema": "namespace ContractVaultApp { entity Role; entity User in [Role] { department: String }; entity ContractAsset { department: String, locked: Bool }; action \"View\", \"Approve\" appliesTo { principal: [User], resource: [ContractAsset] }; }",
    "policies": "@id(\"dept-view\") permit(principal in ContractVaultApp::Role::\"Paralegal\", action == ContractVaultApp::Action::\"View\", resource is ContractVaultApp::ContractAsset) when { principal.department == resource.department };\n@id(\"lock-forbid\") forbid(principal, action == ContractVaultApp::Action::\"Approve\", resource is ContractVaultApp::ContractAsset) when { resource.locked == true };",
    "assertions": [
      {
        "description": "Paralegal in Legal dept can View Legal contract",
        "principal": { "type": "User", "id": "u_1", "parents": [{ "type": "Role", "id": "Paralegal" }], "attributes": { "department": "Legal" } },
        "action": "View",
        "resource": { "type": "ContractAsset", "id": "c_1", "attributes": { "department": "Legal", "locked": false } },
        "expectedAllowed": true
      }
    ]
  }'
```

## Step 3: Check Access via `/can` and `/permissions`

```bash
# Single Action Check (/can)
curl -X POST http://localhost:8080/api/v1/apps/app_contract_vault/authorize/can \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_contract_vault" \
  -d '{
    "principal": { "type": "User", "id": "alice", "roles": ["Paralegal"], "attributes": { "department": "Legal" } },
    "action": "View",
    "resource": { "type": "ContractAsset", "id": "c_99", "attributes": { "department": "Legal", "locked": false } }
  }'
```
