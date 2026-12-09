import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  SentinelClient,
  SentinelError,
  SentinelForbiddenError,
  SentinelNotFoundError,
  SentinelUnauthorizedError,
  SentinelValidationError,
} from "../dist/index.js";

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

test("SentinelClient HTTP transport sends all auth headers and handles Data Plane methods", async () => {
  const seen = [];
  const { server, port } = await startMockServer((req, res) => {
    seen.push({ method: req.method, url: req.url, headers: req.headers });
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url.endsWith("/can")) {
      res.end(JSON.stringify({ allowed: true, decision: "Allow", policyVersion: 1, determiningPolicies: ["p1"], errors: [], evaluationDurationMs: 0.4 }));
    } else if (req.url.endsWith("/can-batch")) {
      res.end(JSON.stringify({ policyVersion: 1, results: [{ correlationId: "c1", allowed: true, determiningPolicies: ["p1"] }], evaluationDurationMs: 0.3 }));
    } else if (req.url.endsWith("/permissions")) {
      res.end(JSON.stringify({ principal: "User::\"alice\"", resource: "Doc::\"1\"", policyVersion: 1, permissions: ["View", "Edit"], evaluationDurationMs: 0.2 }));
    } else if (req.url.endsWith("/explain")) {
      res.end(JSON.stringify({ allowed: true, decision: "Allow", policyVersion: 1, determiningPolicies: ["p1"] }));
    } else {
      res.end(JSON.stringify({}));
    }
  });

  try {
    const client = new SentinelClient({
      endpoint: `http://127.0.0.1:${port}`,
      transport: "http",
      defaultAppId: "app_demo",
      apiKey: "snt_live_test_key",
      platformAdminKey: "adm_1",
      oauthClientId: "m2m_1",
      bearerTokenProvider: async () => "jwt_123",
      authHeadersProvider: () => ({ "X-Custom-Sig": "hmac-xyz" }),
      logLevel: "silent",
    });

    const can = await client.authz.can({ principal: { type: "User", id: "alice" }, action: "View", resource: { type: "Document", id: "doc1" } });
    assert.equal(can.allowed, true);
    assert.equal(seen[0].headers["x-api-key"], "snt_live_test_key");
    assert.equal(seen[0].headers["authorization"], "Bearer jwt_123");
    assert.equal(seen[0].headers["x-platform-admin-key"], "adm_1");
    assert.equal(seen[0].headers["x-oauth-client-id"], "m2m_1");
    assert.equal(seen[0].headers["x-custom-sig"], "hmac-xyz");

    const batch = await client.authz.canBatch({
      principal: { type: "User", id: "alice" },
      items: [{ correlationId: "c1", action: "View", resource: { type: "Doc", id: "1" } }],
    });
    assert.equal(batch.results[0].allowed, true);

    const perms = await client.authz.permissions({ principal: { type: "User", id: "alice" }, resource: { type: "Doc", id: "1" } });
    assert.deepEqual(perms.permissions, ["View", "Edit"]);

    const explain = await client.authz.explain({ principal: { type: "User", id: "alice" }, action: "View", resource: { type: "Doc", id: "1" } });
    assert.equal(explain.allowed, true);

    client.close();
  } finally {
    server.close();
  }
});

test("SentinelClient HTTP transport maps 400/401/403/404/422/500 and delete 204/404 accurately", async () => {
  const { server, port } = await startMockServer((req, res) => {
    if (req.method === "DELETE" && req.url.endsWith("/k-ok")) {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === "DELETE" && req.url.endsWith("/k-missing")) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    const statusMap = {
      "/api/v1/apps/a400/policies": 400,
      "/api/v1/apps/a401/policies": 401,
      "/api/v1/apps/a403/policies": 403,
      "/api/v1/apps/a404/policies": 404,
      "/api/v1/apps/a422/policies": 422,
      "/api/v1/apps/a500/policies": 500,
    };
    const code = statusMap[req.url] ?? 500;
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ title: `err-${code}` }));
  });

  try {
    const client = new SentinelClient({
      endpoint: `http://127.0.0.1:${port}`,
      defaultAppId: "app_demo",
      logLevel: "silent",
    });

    assert.equal(await client.apiKeys.revoke("k-ok"), true);
    assert.equal(await client.apiKeys.revoke("k-missing"), false);

    await assert.rejects(() => client.policies.list("a400"), SentinelValidationError);
    await assert.rejects(() => client.policies.list("a422"), SentinelValidationError);
    await assert.rejects(() => client.policies.list("a401"), SentinelUnauthorizedError);
    await assert.rejects(() => client.policies.list("a403"), SentinelForbiddenError);
    await assert.rejects(() => client.policies.list("a404"), SentinelNotFoundError);
    await assert.rejects(() => client.policies.list("a500"), SentinelError);

    client.close();
  } finally {
    server.close();
  }
});

test("SentinelClient requires appId and emits structured INFO/WARN/ERROR/TRACE logs + OTel spans", async () => {
  const logs = [];
  const spans = [];
  const spyLogger = {
    info: (msg, meta) => logs.push({ level: "info", msg, meta }),
    warn: (msg, meta) => logs.push({ level: "warn", msg, meta }),
    error: (msg, meta) => logs.push({ level: "error", msg, meta }),
    trace: (msg, meta) => logs.push({ level: "trace", msg, meta }),
  };
  const spyTracer = {
    startSpan: (name, opts) => {
      const s = { name, attrs: { ...(opts?.attributes ?? {}) }, status: null, ended: false };
      spans.push(s);
      return {
        setAttribute: (k, v) => { s.attrs[k] = v; },
        setStatus: (st) => { s.status = st; },
        end: () => { s.ended = true; },
      };
    },
  };

  let mode = "ok";
  const { server, port } = await startMockServer((_req, res) => {
    const finish = () => {
      if (mode === "403") { res.writeHead(403); res.end("forbidden"); return; }
      if (mode === "500") { res.writeHead(500); res.end("server err"); return; }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ allowed: true, decision: "Allow", policyVersion: 1, determiningPolicies: [], errors: [], evaluationDurationMs: 0.1 }));
    };
    if (mode === "slow") setTimeout(finish, 25);
    else finish();
  });

  try {
    const noAppClient = new SentinelClient({ endpoint: `http://127.0.0.1:${port}`, logLevel: "silent" });
    assert.throws(() => noAppClient.policies.list(), /appId/);
    noAppClient.close();

    const client = new SentinelClient({
      endpoint: `http://127.0.0.1:${port}`,
      defaultAppId: "app_obs",
      apiKey: "snt_live_do_not_leak",
      logger: spyLogger,
      enableOpenTelemetry: true,
      otelTracer: spyTracer,
      slowRequestThresholdMs: 10,
    });

    // INFO on init without leaking secret
    assert.ok(logs.some((l) => l.level === "info" && l.msg.includes("initialized")));
    assert.ok(!JSON.stringify(logs).includes("snt_live_do_not_leak"));

    // TRACE + OTel span on normal call
    await client.authz.can({ principal: { type: "User", id: "a" }, action: "View", resource: { type: "Doc", id: "1" } });
    assert.ok(logs.some((l) => l.level === "trace" && l.msg.includes("completed")));
    assert.equal(spans.length, 1);
    assert.equal(spans[0].ended, true);
    assert.equal(spans[0].status.code, 1);

    // WARN on slow request
    mode = "slow";
    await client.authz.can({ principal: { type: "User", id: "a" }, action: "View", resource: { type: "Doc", id: "1" } });
    assert.ok(logs.some((l) => l.level === "warn" && l.msg.includes("slow")));

    // WARN on 403
    mode = "403";
    await assert.rejects(() => client.authz.can({ principal: { type: "User", id: "a" }, action: "View", resource: { type: "Doc", id: "1" } }), SentinelForbiddenError);
    assert.ok(logs.some((l) => l.level === "warn" && l.msg.includes("rejected")));

    // ERROR on 500 + OTel error status
    mode = "500";
    await assert.rejects(() => client.authz.can({ principal: { type: "User", id: "a" }, action: "View", resource: { type: "Doc", id: "1" } }), SentinelError);
    assert.ok(logs.some((l) => l.level === "error" && l.msg.includes("failed")));
    assert.equal(spans.at(-1).status.code, 2);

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
    apiKey: "snt_live_test_key",
    logLevel: "silent",
  });
  assert.ok(client.authz.can);
  assert.ok(client.apiKeys.updatePolicy);
  client.close();
});
