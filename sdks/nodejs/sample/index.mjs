// Simple Sentinel v2 Node.js SDK sample
//
// Run:
//   export SENTINEL_ENDPOINT=http://localhost:8080
//   export SENTINEL_APP_ID=app_global_corp_hierarchy
//   export SENTINEL_API_KEY=snt_live_...
//   export SENTINEL_TRANSPORT=http   # or grpc
//   cd sdks/nodejs && npm run build && node sample/index.mjs

import { SentinelClient, SentinelForbiddenError, SentinelUnauthorizedError } from "../dist/index.js";

const apiKey = process.env.SENTINEL_API_KEY;
if (!apiKey) {
  throw new Error("Set SENTINEL_API_KEY to a scoped App API Key (snt_live_...).");
}

const sentinel = new SentinelClient({
  endpoint: process.env.SENTINEL_ENDPOINT ?? "http://localhost:8080",
  grpcEndpoint: process.env.SENTINEL_GRPC_ENDPOINT,
  transport: process.env.SENTINEL_TRANSPORT === "grpc" ? "grpc" : "http",
  defaultAppId: process.env.SENTINEL_APP_ID ?? "app_global_corp_hierarchy",
  apiKey
});

try {
  const decision = await sentinel.authz.can({
    principal: { type: "User", id: "vp_marcus" },
    action: "View",
    resource: { type: "Document", id: "doc_emea_q4_plan" }
  });
  console.log("[Can]", { allowed: decision.allowed, decision: decision.decision, policyVersion: decision.policyVersion });

  const perms = await sentinel.authz.permissions({
    principal: { type: "User", id: "dir_priya" },
    resource: { type: "Document", id: "doc_emea_eng_arch" }
  });
  console.log("[Permissions] Allowed actions:", perms.permissions);
} catch (err) {
  if (err instanceof SentinelForbiddenError) {
    console.error("Denied by App API Key policy:", err.message);
  } else if (err instanceof SentinelUnauthorizedError) {
    console.error("Invalid, expired, or revoked API key:", err.message);
  } else {
    throw err;
  }
} finally {
  sentinel.close();
}
