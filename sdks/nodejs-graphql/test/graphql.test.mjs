import test from "node:test";
import assert from "node:assert/strict";
import {
  SentinelGraphqlDataLoader,
  SentinelGraphqlForbiddenError,
  wrapResolverWithAuthz,
  createSentinelApolloPlugin,
} from "../dist/index.js";

test("SentinelGraphqlDataLoader collapses 25 concurrent checks into 1 CheckCanBatch RPC and memoizes duplicates", async () => {
  let rpcCount = 0;
  let lastBatchSize = 0;

  const fakeAuthorizer = {
    async canBatch(req) {
      rpcCount += 1;
      lastBatchSize = req.items.length;
      return {
        policyVersion: 1,
        evaluationDurationMs: 0.4,
        results: req.items.map((item) => ({
          correlationId: item.correlationId,
          allowed: item.resource.id !== "inv-denied",
          determiningPolicies: ["policy0"],
        })),
      };
    },
  };

  const loader = new SentinelGraphqlDataLoader({
    authorizer: fakeAuthorizer,
    principal: { type: "User", id: "alice" },
    appId: "app_billing",
  });

  // Fire 25 concurrent checks including duplicates and one denied item
  const checks = [];
  for (let i = 0; i < 20; i++) {
    checks.push(loader.can("ReadAmount", { type: "Invoice", id: `inv-${i}` }));
  }
  // 4 duplicate checks (must be memoized!)
  checks.push(loader.can("ReadAmount", { type: "Invoice", id: "inv-0" }));
  checks.push(loader.can("ReadAmount", { type: "Invoice", id: "inv-1" }));
  checks.push(loader.can("ReadAmount", { type: "Invoice", id: "inv-2" }));
  checks.push(loader.can("ReadAmount", { type: "Invoice", id: "inv-3" }));
  // 1 denied item
  checks.push(loader.can("ReadAmount", { type: "Invoice", id: "inv-denied" }));

  const results = await Promise.all(checks);
  assert.equal(rpcCount, 1, "Expected exactly 1 batched RPC for all 25 concurrent checks");
  assert.equal(lastBatchSize, 21, "Expected 21 unique items (4 duplicates deduplicated)");
  assert.equal(results[0], true);
  assert.equal(results[24], false);
});

test("wrapResolverWithAuthz supports THROW and NULL field masking + Apollo plugin context injection", async () => {
  const fakeAuthorizer = {
    async canBatch(req) {
      return {
        policyVersion: 2,
        evaluationDurationMs: 0.2,
        results: req.items.map((item) => ({
          correlationId: item.correlationId,
          allowed: item.action === "ReadAmount",
          determiningPolicies: [],
        })),
      };
    },
  };

  const plugin = createSentinelApolloPlugin({
    authorizer: fakeAuthorizer,
    appId: "app_billing",
    resolvePrincipal: () => ({ type: "User", id: "bob" }),
  });

  const ctx = {};
  await plugin.requestDidStart({ contextValue: ctx });

  const amountResolver = wrapResolverWithAuthz(
    (src) => src.amount,
    { action: "ReadAmount", resourceType: "Invoice", idField: "id", onDeny: "THROW" }
  );
  const notesResolver = wrapResolverWithAuthz(
    (src) => src.internalNotes,
    { action: "ReadInternalNotes", resourceType: "Invoice", idField: "id", onDeny: "NULL" }
  );
  const approveResolver = wrapResolverWithAuthz(
    (_src, args) => ({ id: args.id, approved: true }),
    { action: "Approve", resourceType: "Invoice", idArg: "id", onDeny: "THROW" }
  );

  const invoice = { id: "inv-100", amount: 5000, internalNotes: "Top secret" };

  // Allowed field returns value
  assert.equal(await amountResolver(invoice, {}, ctx), 5000);
  // Denied field with onDeny="NULL" returns null without throwing
  assert.equal(await notesResolver(invoice, {}, ctx), null);
  // Denied mutation with onDeny="THROW" throws FORBIDDEN
  await assert.rejects(
    () => approveResolver(null, { id: "inv-100" }, ctx),
    (err) => err instanceof SentinelGraphqlForbiddenError && err.extensions.code === "FORBIDDEN"
  );
});

test("SentinelGraphqlDataLoader chunks by maxBatchSize, supports filterAuthorized & requireCan, and fails closed on missing correlationId/context", async () => {
  const batchSizes = [];
  const fakeAuthorizer = {
    async canBatch(req) {
      batchSizes.push(req.items.length);
      return {
        policyVersion: 1,
        evaluationDurationMs: 0.1,
        // Intentionally omit correlationId for "omit-me" to test fail-closed
        results: req.items
          .filter((i) => i.resource.id !== "omit-me")
          .map((item) => ({
            correlationId: item.correlationId,
            allowed: item.resource.id.startsWith("allow-"),
            determiningPolicies: [],
          })),
      };
    },
  };

  const loader = new SentinelGraphqlDataLoader({
    authorizer: fakeAuthorizer,
    principal: { type: "User", id: "alice" },
    maxBatchSize: 5,
  });

  const rows = Array.from({ length: 12 }, (_, i) => ({
    id: i % 2 === 0 ? `allow-${i}` : `deny-${i}`,
  }));
  const filtered = await loader.filterAuthorized(rows, "Read", (r) => ({ type: "Doc", id: r.id }));
  assert.equal(filtered.length, 6);
  assert.deepEqual(batchSizes, [5, 5, 2], "Expected 12 items chunked into 5 + 5 + 2");

  // Missing correlationId in PDP response must fail closed (false)
  assert.equal(await loader.can("Read", { type: "Doc", id: "omit-me" }), false);

  // requireCan throws FORBIDDEN when denied
  await assert.rejects(
    () => loader.requireCan("Delete", { type: "Doc", id: "deny-1" }),
    (err) => err instanceof SentinelGraphqlForbiddenError && err.extensions.code === "FORBIDDEN"
  );

  // Missing context.sentinelAuthz fails closed
  const wrapped = wrapResolverWithAuthz(() => "ok", { action: "Read", resourceType: "Doc" });
  await assert.rejects(
    () => wrapped({}, {}, {}),
    (err) => err instanceof SentinelGraphqlForbiddenError && err.extensions.code === "FORBIDDEN"
  );
});
