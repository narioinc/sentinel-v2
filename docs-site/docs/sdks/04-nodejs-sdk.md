---
id: nodejs
title: "Node.js / TypeScript SDK Guide"
sidebar_label: "Node.js (TypeScript)"
slug: /sdks/nodejs
---

# Node.js / TypeScript SDK (`@sentinel-authz/sdk`)

Source location: [`sdks/nodejs`](https://github.com/narioinc/sentinel-v2/tree/main/sdks/nodejs)

## 1. Install & Initialize (HTTP ↔ gRPC in 1 Line)

```bash
npm install @sentinel-authz/sdk
```

```ts
import { SentinelClient } from "@sentinel-authz/sdk";

export const sentinel = new SentinelClient({
  endpoint: "http://sentinel-pdp:8080",
  grpcEndpoint: "sentinel-pdp:8081",
  transport: "grpc", // Switch to "http" with zero call-site changes
  defaultAppId: "app_global_corp_hierarchy",
  apiKey: process.env.SENTINEL_API_KEY, // snt_live_...
  timeoutMs: 5000
});
```

## 2. Enforce Access with `can` & `canBatch` (Express / Fastify Middleware)

```ts
export function requirePermission(action: string, resourceType: string) {
  return async (req: any, res: any, next: any) => {
    const decision = await sentinel.authz.can({
      principal: { type: "User", id: req.user.id },
      action,
      resource: { type: resourceType, id: req.params.id },
      tenantId: req.headers["x-tenant-id"]
    });
    if (!decision.allowed) return res.status(403).json({ error: "Forbidden", policyVersion: decision.policyVersion });
    next();
  };
}
```

Batch check:

```ts
const batch = await sentinel.authz.canBatch({
  principal: { type: "User", id: "vp_marcus" },
  items: [
    { correlationId: "d1", action: "View", resource: { type: "Document", id: "doc_emea_q4_plan" } },
    { correlationId: "d2", action: "View", resource: { type: "Document", id: "doc_global_strategy" } }
  ]
});
```

## 3. UI Action Discovery with `permissions`

```ts
const perms = await sentinel.authz.permissions({
  principal: { type: "User", id: "dir_priya" },
  resource: { type: "Document", id: "doc_emea_eng_arch" }
});
console.log("Allowed UI buttons:", perms.permissions);
```

## 4. Multi-Tenant `tenantId` & N:1 Policy Profiles

```ts
await sentinel.policies.create({ policyId: "enterprise-strict", displayName: "Enterprise Strict" });
await sentinel.tenants.register({ tenantId: "tenant-acme", displayName: "Acme Corp", assignedPolicyId: "enterprise-strict" });
```

## 5. Hierarchical Organization Entity Sync

```ts
await sentinel.entities.sync({
  tenantId: "_app",
  entities: [
    { type: "OrgUnit", id: "corp_global", parents: [], attributes: { level: 0 } },
    { type: "OrgUnit", id: "region_emea", parents: [{ type: "OrgUnit", id: "corp_global" }], attributes: { level: 1 } }
  ]
});
```

## 6. Temporary JIT Roles & M2M Service Principals

```ts
const grant = await sentinel.roles.grantTemporary("User", "eng_lucas", {
  roleId: "EmergencyReleaseApprover",
  durationMinutes: 30,
  reason: "INC-4821 production hotfix"
});
await sentinel.roles.revokeGrant("User", "eng_lucas", grant.grantId as string);
```

## 7. Policy Publishing, Rollback, Explain, Audit & Key Policies

```ts
import { SentinelForbiddenError } from "@sentinel-authz/sdk";

try {
  await sentinel.policies.activateVersion(1, "Rollback to v1", "default");
  const trace = await sentinel.authz.explain({
    principal: { type: "User", id: "eng_lucas" },
    action: "View",
    resource: { type: "Document", id: "doc_global_strategy" }
  });
  const audit = await sentinel.audit.queryApp({ outcome: "Deny", limit: 25 });
  await sentinel.apiKeys.updatePolicy("k_abc123", {
    statements: [
      { effect: "Allow", resources: ["authorize"], actions: ["check"] },
      { effect: "Deny", resources: ["tenants", "keys"], actions: ["*"] }
    ]
  });
} catch (err) {
  if (err instanceof SentinelForbiddenError) {
    console.error("Denied by App API Key policy:", err.message);
  }
}
```
