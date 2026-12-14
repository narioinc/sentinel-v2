import test from "node:test";
import assert from "node:assert/strict";
import { DELEGATION_HEADER, DelegationChain, DelegationError } from "../dist/index.js";

const SECRET = "sentinel-agent-mesh-node-secret";

test("DelegationChain start, strict attenuation, sign, verify, and context", () => {
  const root = DelegationChain.start({
    rootPrincipal: "User::alice",
    originRole: "admin",
    tenantId: "tenant_acme",
    workflowId: "wf_101",
    allowedScopes: ["order_work", "get_update"],
    maxDepth: 2,
    ttlSeconds: 600,
  });

  const hop1 = root.nextHop("orchestrator", {
    attenuateScopes: ["get_update", "cancel_work"],
    hitlApproved: true,
  });

  assert.equal(hop1.payload.delegation_depth, 1);
  assert.deepEqual(hop1.payload.agent_chain, ["orchestrator"]);
  assert.deepEqual(hop1.payload.allowed_scopes, ["get_update"]);
  assert.equal(hop1.payload.hitl_approved, true);

  const headers = hop1.toHeaders(SECRET);
  assert.ok(headers[DELEGATION_HEADER]);

  const verified = DelegationChain.fromHeaders(headers, SECRET);
  assert.deepEqual(verified.payload, hop1.payload);

  const ctx = verified.toSentinelContext();
  assert.equal(ctx.delegation_depth, 1);
  assert.equal(ctx.hitl_approved, true);
  assert.equal(ctx.delegation_signed, true);
});

test("DelegationChain rejects cycles, depth overflow, tamper, and expiry", () => {
  const root = DelegationChain.start({
    rootPrincipal: "User::bob",
    originRole: "dev",
    tenantId: "t1",
    workflowId: "wf_2",
    maxDepth: 1,
    ttlSeconds: 60,
  });
  const hop1 = root.nextHop("agent-a");

  assert.throws(() => hop1.nextHop("agent-a"), DelegationError);
  assert.throws(() => hop1.nextHop("agent-b"), DelegationError);

  const token = hop1.sign(SECRET);
  assert.throws(() => DelegationChain.verify(`${token}X`, SECRET), DelegationError);
  assert.throws(() => DelegationChain.verify(token, "wrong-secret"), DelegationError);
  assert.throws(
    () => DelegationChain.verify(token, SECRET, hop1.payload.expires_at_unix + 10),
    DelegationError
  );
});
