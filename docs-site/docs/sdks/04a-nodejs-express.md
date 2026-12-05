---
id: nodejs-express
title: "Express.js Integration (Line-by-Line Guide)"
sidebar_label: "Express.js Deep Dive"
slug: /sdks/nodejs/express
---

# Integrating Sentinel SDK with Express.js (TypeScript)

This guide walks through a complete **Express.js + TypeScript** API using `@sentinel-authz/sdk`, explaining **every line** — from singleton client initialization and reusable route guards to `canBatch` list filtering, UI permissions, centralized error middleware, and graceful shutdown.

## 1. Singleton Client Module (`src/sentinel.ts`)

```ts
import { SentinelClient } from "@sentinel-authz/sdk";

if (!process.env.SENTINEL_API_KEY) {
  throw new Error("SENTINEL_API_KEY environment variable is required.");
}

export const sentinel = new SentinelClient({
  endpoint: process.env.SENTINEL_ENDPOINT ?? "http://sentinel-pdp:8080",
  grpcEndpoint: process.env.SENTINEL_GRPC_ENDPOINT ?? "sentinel-pdp:8081",
  transport: process.env.SENTINEL_TRANSPORT === "grpc" ? "grpc" : "http",
  defaultAppId: process.env.SENTINEL_APP_ID ?? "app_global_corp_hierarchy",
  apiKey: process.env.SENTINEL_API_KEY,
  timeoutMs: 5000
});
```

### Line-by-Line Explanation
- **Fail-fast startup check (`if (!process.env.SENTINEL_API_KEY)`)**: Prevents a container from starting without a valid `snt_live_...` secret mounted from Kubernetes/Vault.
- **Module-level singleton (`export const sentinel`)**: Node.js caches ES module exports, so every route shares a single HTTP keep-alive agent or gRPC HTTP/2 channel.
- **`transport: process.env.SENTINEL_TRANSPORT === "grpc" ? "grpc" : "http"`**: Allows switching between REST and gRPC per environment without modifying any Express routes.
- **`timeoutMs: 5000`**: Cancels slow calls via `AbortController` (HTTP) or gRPC `deadline` so Express requests never hang indefinitely.

---

## 2. Reusable Express Authorization Middleware (`src/middleware/requirePermission.ts`)

```ts
import type { Request, Response, NextFunction } from "express";
import { sentinel } from "../sentinel.js";

export interface AuthenticatedRequest extends Request {
  user?: { id: string; tenantId?: string };
}

export function requirePermission(
  action: string,
  resourceType: string,
  paramName = "docId"
) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const userId = req.user?.id;
      if (!userId) {
        return res.status(401).json({ error: "Authentication required" });
      }

      const resourceId = req.params[paramName];
      if (!resourceId) {
        return res.status(400).json({ error: `Missing route param: ${paramName}` });
      }

      const decision = await sentinel.authz.can({
        principal: { type: "User", id: userId },
        action,
        resource: { type: resourceType, id: resourceId },
        context: {
          method: req.method,
          ip: req.ip
        },
        tenantId: req.user?.tenantId ?? (req.headers["x-tenant-id"] as string | undefined)
      });

      if (!decision.allowed) {
        return res.status(403).json({
          error: "Forbidden",
          action,
          resource: `${resourceType}::"${resourceId}"`,
          policyVersion: decision.policyVersion
        });
      }

      return next();
    } catch (err) {
      return next(err); // Forward SentinelForbiddenError / SentinelUnauthorizedError to Express error handler
    }
  };
}
```

### Line-by-Line Explanation
- **Higher-order factory (`requirePermission(action, resourceType, paramName)`)**: Returns a standard Express middleware `(req, res, next)` bound to a specific Cedar action & resource type.
- **`req.user?.id`**: Comes from your upstream JWT/session middleware (e.g. Passport, `express-jwt`, Auth0) — never from user-supplied query params.
- **`tenantId`**: Propagates multi-tenant context so Sentinel evaluates the exact policy profile assigned to that sub-tenant.
- **`return next(err)`**: Any SDK-level error (`SentinelForbiddenError` if your service's `X-Api-Key` policy lacks `authorize:check`, or `SentinelUnauthorizedError` if the key expired) is routed to Express's centralized error handler rather than crashing the event loop.

---

## 3. Express Routes, Bulk Filtering (`canBatch`), Error Handler & Graceful Shutdown (`src/app.ts`)

```ts
import express from "express";
import { SentinelForbiddenError, SentinelUnauthorizedError } from "@sentinel-authz/sdk";
import { sentinel } from "./sentinel.js";
import { requirePermission, type AuthenticatedRequest } from "./middleware/requirePermission.js";

const app = express();
app.use(express.json());

// Protected single-resource routes
app.get("/api/documents/:docId", requirePermission("View", "Document", "docId"), (req, res) => {
  res.json({ docId: req.params.docId, title: "EMEA Q4 Plan" });
});

app.put("/api/documents/:docId", requirePermission("Edit", "Document", "docId"), (req, res) => {
  res.json({ docId: req.params.docId, updated: true });
});

// Bulk list filtering with canBatch (1 network call for N documents)
app.get("/api/documents", async (req: AuthenticatedRequest, res, next) => {
  try {
    const ids = ["doc_emea_q4_plan", "doc_eu_platform_spec", "doc_global_strategy"];
    const batch = await sentinel.authz.canBatch({
      principal: { type: "User", id: req.user!.id },
      items: ids.map((id) => ({
        correlationId: id,
        action: "View",
        resource: { type: "Document", id }
      }))
    });
    const visible = batch.results.filter((r) => r.allowed).map((r) => r.correlationId);
    res.json({ documents: visible, policyVersion: batch.policyVersion });
  } catch (err) {
    next(err);
  }
});

// UI permissions endpoint for React/Vue button visibility
app.get("/api/documents/:docId/permissions", async (req: AuthenticatedRequest, res, next) => {
  try {
    const perms = await sentinel.authz.permissions({
      principal: { type: "User", id: req.user!.id },
      resource: { type: "Document", id: req.params.docId }
    });
    res.json({ allowedActions: perms.permissions });
  } catch (err) {
    next(err);
  }
});

// Centralized Sentinel SDK error handler
app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof SentinelForbiddenError) {
    return res.status(500).json({ error: "Service API key policy denied Sentinel operation" });
  }
  if (err instanceof SentinelUnauthorizedError) {
    return res.status(503).json({ error: "Service API key expired or revoked" });
  }
  return res.status(500).json({ error: "Internal server error" });
});

const server = app.listen(3000);

// Cleanly close gRPC channels on Kubernetes SIGTERM
process.on("SIGTERM", () => {
  sentinel.close();
  server.close();
});
```
