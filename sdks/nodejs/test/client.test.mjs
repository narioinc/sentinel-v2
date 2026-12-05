import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { SentinelClient, SentinelForbiddenError } from "../dist/index.js";

test("SentinelClient HTTP transport sends X-Api-Key and maps 403 to SentinelForbiddenError", async () => {
  const seenHeaders = [];
  const server = http.createServer((req, res) => {
    seenHeaders.push(req.headers["x-api-key"]);
    if (req.url === "/api/v1/apps/app_demo/authorize/can") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ allowed: true, decision: "Allow", policyVersion: 1, determiningPolicies: ["p1"], errors: [], evaluationDurationMs: 0.4 }));
      return;
    }
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ title: "API Key Policy Denied" }));
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();

  try {
    const client = new SentinelClient({
      endpoint: `http://127.0.0.1:${port}`,
      transport: "http",
      defaultAppId: "app_demo",
      apiKey: "snt_live_test_key"
    });

    const can = await client.authz.can({
      principal: { type: "User", id: "alice" },
      action: "View",
      resource: { type: "Document", id: "doc1" }
    });
    assert.equal(can.allowed, true);
    assert.equal(seenHeaders[0], "snt_live_test_key");

    await assert.rejects(() => client.tenants.list(), SentinelForbiddenError);
    client.close();
  } finally {
    server.close();
  }
});

test("SentinelClient gRPC transport initializes cleanly with bundled authz.proto", () => {
  const client = new SentinelClient({
    endpoint: "http://127.0.0.1:8081",
    transport: "grpc",
    defaultAppId: "app_demo",
    apiKey: "snt_live_test_key"
  });
  assert.ok(client.authz.can);
  assert.ok(client.apiKeys.updatePolicy);
  client.close();
});
