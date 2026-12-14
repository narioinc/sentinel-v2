---
id: nodejs
title: Node.js / TypeScript SDK — Agent Mesh Integration
sidebar_label: Node.js / TypeScript (Express)
---

# Node.js / TypeScript SDK: Sentinel Agent Mesh Integration

This page documents every exported class, interface, constant, and method in `@sentinel/authz-sdk` for Agent Mesh delegation, followed by complete **Orchestrator** and **Express MCP Specialist** examples with line-by-line explanations.

---

## 1. Install

```bash
npm install @sentinel/authz-sdk express
```

---

## 2. API Reference (`@sentinel/authz-sdk`)

### Constants & Errors
- **`DELEGATION_HEADER = "X-Sentinel-Delegation"`**: Canonical HTTP header name for signed delegation tokens.
- **`class DelegationError extends Error`**: Thrown fail-closed (`name === "DelegationError"`) on invalid input, malformed header, failed `crypto.timingSafeEqual` signature check, expired token, cycle detection, or depth overflow.

### Interfaces

#### `interface DelegationChainPayload`
Wire-format JSON object carried inside `DelegationChain.payload`:
```typescript
export interface DelegationChainPayload {
  root_principal: string;
  origin_role: string;
  tenant_id: string;
  workflow_id: string;
  delegation_depth: number;
  max_depth: number;
  agent_chain: string[];
  allowed_scopes: string[];
  hitl_approved: boolean;
  expires_at_unix: number;
}
```

#### `interface StartDelegationOptions`
Input options object for `DelegationChain.start(opts)`:
```typescript
export interface StartDelegationOptions {
  rootPrincipal: string;       // Required (e.g. "User::alice")
  originRole: string;          // Originating human role
  tenantId: string;            // Tenant isolation boundary
  workflowId: string;          // Active workflow/session ID
  allowedScopes?: string[];    // Defaults to ["order_work","get_update","check_completion","invoke_tool"]
  maxDepth?: number;           // Defaults to 3 (must be >= 1)
  ttlSeconds?: number;         // Defaults to 900 (clamped >= 30)
  hitlApproved?: boolean;      // Defaults to false
}
```

### `class DelegationChain`

| Member / Method | Signature | Description |
| :--- | :--- | :--- |
| **`payload`** | `readonly payload: DelegationChainPayload` | Immutable snapshot of the verified delegation claims. |
| **`DelegationChain.start(opts)`** | `(opts: StartDelegationOptions) => DelegationChain` | Starts a Hop-0 root chain with deduplicated scopes and computed `expires_at_unix`. |
| **`.nextHop(callingAgentId, opts?)`** | `(id: string, opts?: { attenuateScopes?: string[]; hitlApproved?: boolean }) => DelegationChain` | Increments `delegation_depth`, appends `callingAgentId` to `agent_chain`, and intersects `allowed_scopes` with `attenuateScopes`. Throws `DelegationError` on loop or `nextDepth > max_depth`. |
| **`.sign(secret)`** | `(secret: string \| Buffer) => string` | Encodes payload as `base64url` JSON and appends `.` + `base64url(HMAC-SHA256)`. |
| **`.toHeaders(secret)`** | `(secret: string \| Buffer) => Record<string, string>` | Returns `{ "X-Sentinel-Delegation": this.sign(secret) }`. |
| **`DelegationChain.verify(token, secret, nowUnix?)`** | `(token: string, secret: string \| Buffer, nowUnix?: number) => DelegationChain` | Verifies HMAC-SHA256 using `crypto.timingSafeEqual`, validates expiry and depth bounds, and returns a `DelegationChain`. |
| **`DelegationChain.fromHeaders(headers, secret)`** | `(headers: Record<string, string \| string[] \| undefined>, secret: string \| Buffer) => DelegationChain` | Case-insensitively reads `X-Sentinel-Delegation` from Node.js `IncomingHttpHeaders` / Express `req.headers` and calls `verify(...)`. |
| **`.toSentinelContext(delegationSigned?)`** | `(delegationSigned?: boolean) => Record<string, unknown>` | Produces the exact Cedar `context` object for `sentinel.can(...)`. |

---

## 3. Orchestrator Agent Example (Outbound MCP Call)

```typescript
import { DelegationChain } from "@sentinel/authz-sdk";               // Line 1

const DELEGATION_SECRET = process.env.SENTINEL_DELEGATION_SECRET!;   // Line 3
const AGENT_KEY = process.env.SENTINEL_AGENT_KEY!;                   // Line 4

export async function requestRefund(                                 // Line 6
  userId: string, originRole: string, tenantId: string,              // Line 7
  workflowId: string, invoiceId: string, hitlApproved: boolean       // Line 8
) {
  const root = DelegationChain.start({                               // Line 10
    rootPrincipal: `User::${userId}`,                                // Line 11
    originRole,                                                      // Line 12
    tenantId,                                                        // Line 13
    workflowId,                                                      // Line 14
    allowedScopes: ["order_work", "get_update", "invoke_tool"],      // Line 15
    maxDepth: 3,                                                     // Line 16
    ttlSeconds: 600,                                                 // Line 17
    hitlApproved,                                                    // Line 18
  });

  const hop1 = root.nextHop("support-orchestrator", {                // Line 21
    attenuateScopes: ["invoke_tool"],                                // Line 22
  });

  const resp = await fetch("https://billing-agent.internal/mcp", {   // Line 25
    method: "POST",                                                  // Line 26
    headers: {                                                       // Line 27
      "Content-Type": "application/json",                            // Line 28
      "X-Sentinel-Agent-Key": AGENT_KEY,                             // Line 29
      "X-Sentinel-Agent-Id": "support-orchestrator",                 // Line 30
      ...hop1.toHeaders(DELEGATION_SECRET),                          // Line 31
    },
    body: JSON.stringify({                                           // Line 33
      jsonrpc: "2.0",                                                // Line 34
      id: 42,                                                        // Line 35
      method: "tools/call",                                          // Line 36
      params: { name: "issue_refund", arguments: { invoice_id: invoiceId } }, // Line 37
    }),
  });

  return resp.json();                                                // Line 41
}
```

### Line-by-Line Explanation (Orchestrator)
- **Lines 3–4**: Reads the shared delegation HMAC secret and the agent's Sentinel M2M API Key from environment secrets.
- **Lines 10–19 (`DelegationChain.start`)**: Creates the root chain carrying the originating human (`User::${userId}`), their role, tenant, workflow ID, and whether HITL approval was granted (`hitlApproved`).
- **Lines 21–23 (`root.nextHop`)**: Increments depth to `1`, records `"support-orchestrator"` in `agent_chain`, and strictly narrows `allowed_scopes` to `["invoke_tool"]` only.
- **Lines 25–39**: Sends a standard MCP `tools/call` JSON-RPC request with `X-Sentinel-Agent-Key`, `X-Sentinel-Agent-Id`, and the HMAC-signed `X-Sentinel-Delegation` header spread via `...hop1.toHeaders(DELEGATION_SECRET)`.

---

## 4. Express Specialist Agent Example (Inbound Verification)

```typescript
import express from "express";                                       // Line 1
import {                                                             // Line 2
  DelegationChain, DelegationError, SentinelClient,                  // Line 3
} from "@sentinel/authz-sdk";                                        // Line 4

const app = express();                                               // Line 6
app.use(express.json());                                             // Line 7

const DELEGATION_SECRET = process.env.SENTINEL_DELEGATION_SECRET!;   // Line 9
const sentinel = new SentinelClient({                                // Line 10
  baseUrl: process.env.SENTINEL_PDP_URL!,                            // Line 11
  appId: "app_ai_mesh",                                              // Line 12
  apiKey: process.env.SENTINEL_PROXY_API_KEY!,                       // Line 13
});

app.post("/mcp", async (req, res) => {                               // Line 16
  const rpcId = req.body?.id ?? null;                                // Line 17
  const toolName: string = req.body?.params?.name ?? "";             // Line 18
  const callerAgent = String(req.headers["x-sentinel-agent-id"] ?? ""); // Line 19

  let chain: DelegationChain;                                        // Line 21
  try {                                                              // Line 22
    chain = DelegationChain.fromHeaders(req.headers, DELEGATION_SECRET); // Line 23
  } catch (err) {                                                    // Line 24
    const msg = err instanceof DelegationError ? err.message : "Invalid delegation"; // Line 25
    return res.status(403).json({                                    // Line 26
      jsonrpc: "2.0", id: rpcId,                                     // Line 27
      error: { code: -32003, message: `Sentinel Agent Mesh denied: ${msg}` }, // Line 28
    });
  }

  const decision = await sentinel.can({                              // Line 32
    principal: { type: "Agent", id: callerAgent },                   // Line 33
    action: "invoke_tool",                                           // Line 34
    resource: { type: "AgentInterface", id: `billing-agent/${toolName}` }, // Line 35
    context: chain.toSentinelContext(true),                          // Line 36
  });

  if (!decision.allowed) {                                           // Line 39
    return res.status(403).json({                                    // Line 40
      jsonrpc: "2.0", id: rpcId,                                     // Line 41
      error: {                                                       // Line 42
        code: -32003,                                                // Line 43
        message: `Sentinel Agent Mesh denied: ${callerAgent} -> billing-agent/${toolName}`, // Line 44
      },
    });
  }

  return res.json({                                                  // Line 49
    jsonrpc: "2.0", id: rpcId,                                       // Line 50
    result: { content: [{ type: "text", text: `Executed ${toolName}` }] }, // Line 51
  });
});

app.listen(8080);                                                    // Line 55
```

### Line-by-Line Explanation (Specialist)
- **Lines 10–14**: Creates a singleton `SentinelClient` configured for the application's PDP endpoint.
- **Lines 17–19**: Extracts the JSON-RPC `id`, target MCP tool name (`params.name`), and caller agent ID from the inbound request.
- **Lines 21–30 (`DelegationChain.fromHeaders`)**: Verifies the `X-Sentinel-Delegation` HMAC signature in constant time and checks expiry/depth bounds. Any `DelegationError` short-circuits with HTTP `403` + JSON-RPC `-32003`.
- **Lines 32–37 (`sentinel.can`)**: Queries Sentinel PDP with `Principal = Agent::<callerAgent>`, `Action = "invoke_tool"`, `Resource = AgentInterface::"billing-agent/<toolName>"`, and `context = chain.toSentinelContext(true)`.
- **Lines 39–47**: Fails closed if Cedar denies the call (for instance, if `hitl_approved` is `false` on `issue_refund`).
- **Lines 49–53**: Runs the tool only after both cryptographic delegation verification and Cedar authorization pass.
