---
id: protecting-graphql-apis
title: Protecting GraphQL APIs
sidebar_label: Protecting GraphQL APIs
---

# Protecting GraphQL APIs with Sentinel

Unlike REST (where `METHOD + /path` maps cleanly to `Action + Resource`), GraphQL sends all queries and mutations to a single `POST /graphql` endpoint, can select multiple root fields in one payload, and frequently requires **field-level authorization** and **list filtering** without triggering N+1 authorization round-trips.

Sentinel v2 supports GraphQL out of the box at **two layers**—use either one independently or combine them for defense in depth:

1. **Zero-Code Operation-Level Enforcement (`sentinel-proxy`)**: Native GraphQL AST parser in the Rust sidecar proxy that extracts root selections, expands fragments, blocks alias bypasses and `__schema`/`__type` introspection, enforces query depth limits, and checks every root field atomically via `CheckCanBatch`.
2. **Field-Level & Resolver Enforcement (SDK Packages)**: Official DataLoader-batched packages for **Node.js / TypeScript** (`@sentinel-authz/graphql` for Apollo Server, GraphQL Yoga, Mercurius, Envelop) and **.NET** (`Sentinel.Authz.HotChocolate`) that collapse dozens of concurrent field checks into **one `CheckCanBatch` gRPC/HTTP RPC**.

---

## Architecture: Eliminating N+1 Authorization Calls

```mermaid
flowchart LR
    Client["GraphQL Client\n(Apollo / Relay / urql)"] -->|"POST /graphql\n{ query, operationName, variables }"| Proxy["sentinel-proxy (Optional)\nAST Parse · Depth · Introspection\nRoot-Field CheckCanBatch"]
    Proxy -->|"Allowed Operations"| GqlServer["Your GraphQL Server\n(Apollo / Yoga / HotChocolate)"]
    GqlServer -->|"20+ Field Resolvers\nQueue Checks in 1 Tick"| DL["Per-Request Sentinel DataLoader\n(Deduplicates + Batches)"]
    DL -->|"Single CheckCanBatch RPC (< 2 ms)"| PDP["Sentinel PDP\n(gRPC :8081 / HTTP :8080)"]
```

---

## 1. Zero-Code Protection with `sentinel-proxy`

Add a `graphql` block to your `/graphql` route in `sentinel-proxy.yaml`. The proxy parses the GraphQL document into an AST and evaluates every root field in a single batched PDP call.

### Configuration (`sentinel-proxy.yaml`)

```yaml
version: "1"

sentinel:
  transport: grpc
  endpoint: "http://sentinel-pdp-grpc-headless:8081"
  app_id: "app_billing"
  api_key: "${SENTINEL_API_KEY}"

defaults:
  principal:
    type: { literal: "User" }
    id:   { jwt_claim: "sub", verifier: "auth0" }

routes:
  - name: graphql-gateway
    methods: ["POST"]
    path: "/graphql"
    graphql:
      # Cedar Action rendered per root selection (default: "${operation_type}:${root_field}")
      action_template: "${operation_type}:${root_field}"
      # Cedar Resource type (default: literal "GraphQLOperation")
      resource_type: { literal: "GraphQLOperation" }
      # Optional variable used as resource ID (falls back to "${root_field}")
      resource_id_variable: "id"
      resource_id_fallback: "${root_field}"
      # Block __schema and __type introspection queries (default: true)
      block_introspection: true
      # Reject deeply nested DoS queries (default: 15; 0 = unlimited)
      max_depth: 15
      # Require ALL root fields in a multi-field request to be allowed (default: all)
      require: all
```

### Built-In GraphQL Security Guardrails

- **Anti-Alias Bypass**: A query like `mutation { innocent: deleteUser(id: "u1") { ok } }` always resolves the real schema field name **`deleteUser`**, never the alias `innocent`.
- **Fragment Expansion**: Both inline fragments (`... on Query { secretField }`) and named fragments (`...SecretFrag`) are recursively expanded at the root so hidden selections cannot slip past Cedar.
- **Introspection Blocking**: When `block_introspection: true`, any `__schema` or `__type` selection anywhere in the AST is rejected fail-closed with `403 Forbidden` (`__typename` remains allowed for client caches).
- **Depth Limiting**: Queries exceeding `max_depth` are rejected with `400 Bad Request` before reaching your GraphQL server.

### Matching Cedar Schema & Policies

```cedar
// Allow any Viewer to run read-only invoice queries
permit (
  principal in BillingApp::Role::"Viewer",
  action == BillingApp::Action::"query:invoice",
  resource is BillingApp::GraphQLOperation
);

// Only FinanceApprovers may execute the approveInvoice mutation
permit (
  principal in BillingApp::Role::"FinanceApprover",
  action == BillingApp::Action::"mutation:approveInvoice",
  resource is BillingApp::GraphQLOperation
);
```

---

## 2. Node.js / TypeScript (`@sentinel-authz/graphql`)

Located in `sdks/nodejs-graphql/`, **`@sentinel-authz/graphql`** works with **Apollo Server v4**, **GraphQL Yoga**, **Mercurius**, and **Envelop**. It provides:

- `SentinelGraphqlDataLoader`: Per-request microtask batching + deduplication over `CheckCanBatch`.
- `createSentinelApolloPlugin`: Drop-in Apollo Server plugin attaching `contextValue.sentinelAuthz` per request.
- `wrapResolverWithAuthz`: Field/mutation wrapper supporting both `onDeny: "THROW"` (`FORBIDDEN` error) and `onDeny: "NULL"` (silent field masking for sensitive properties like `internalNotes`).

### Example (Apollo Server v4)

```ts
import { ApolloServer } from "@apollo/server";
import { SentinelClient } from "@sentinel-authz/sdk";
import {
  createSentinelApolloPlugin,
  wrapResolverWithAuthz,
} from "@sentinel-authz/graphql";

const sentinel = new SentinelClient({
  endpoint: "http://sentinel-pdp-svc:8080",
  grpcEndpoint: "sentinel-pdp-grpc-headless:8081",
  transport: "grpc",
  defaultAppId: "app_billing",
  apiKey: process.env.SENTINEL_API_KEY!,
});

const resolvers = {
  Query: {
    invoices: async (_src, _args, ctx) => {
      const rows = await db.listInvoices();
      // Filter an entire list in ONE batched Sentinel CheckCanBatch RPC:
      return ctx.sentinelAuthz.filterAuthorized(rows, "Read", (inv) => ({
        type: "Invoice",
        id: inv.id,
      }));
    },
  },
  Invoice: {
    // Throw FORBIDDEN if denied
    amount: wrapResolverWithAuthz((inv) => inv.amount, {
      action: "ReadAmount",
      resourceType: "Invoice",
      idField: "id",
      onDeny: "THROW",
    }),
    // Mask to null without breaking the rest of the query if denied
    internalNotes: wrapResolverWithAuthz((inv) => inv.internalNotes, {
      action: "ReadInternalNotes",
      resourceType: "Invoice",
      idField: "id",
      onDeny: "NULL",
    }),
  },
  Mutation: {
    approveInvoice: wrapResolverWithAuthz(
      (_src, args) => db.approveInvoice(args.id),
      { action: "Approve", resourceType: "Invoice", idArg: "id" }
    ),
  },
};

const server = new ApolloServer({
  typeDefs,
  resolvers,
  plugins: [
    createSentinelApolloPlugin({
      authorizer: sentinel.authz,
      appId: "app_billing",
      resolvePrincipal: (ctx) => ({ type: "User", id: ctx.user.sub }),
      resolveTenantId: (ctx) => ctx.user.tenantId,
    }),
  ],
});
```

---

## 3. .NET (`Sentinel.Authz.HotChocolate`)

Located in `sdks/dotnet/Sentinel.Authz.HotChocolate/`, **`Sentinel.Authz.HotChocolate`** integrates directly with **HotChocolate** and GreenDonut `BatchDataLoader`:

- `[SentinelAuthorize(Action, ResourceType, ...)]`: Declarative attribute for Query, Mutation, and Object fields.
- `SentinelAuthzDataLoader`: Collapses all concurrent field checks within a GraphQL execution into a single `ISentinelClient.Authz.CanBatchAsync` call.
- `OnDeny = SentinelDenyBehavior.Throw` (`AUTH_NOT_AUTHORIZED` error) or `SentinelDenyBehavior.Null` (field masking).

### Registration (`Program.cs`)

```csharp
using Sentinel.Authz.Sdk;
using Sentinel.Authz.HotChocolate;

builder.Services.AddSentinelClient(opts =>
{
    opts.Endpoint = "http://sentinel-pdp-svc:8080";
    opts.GrpcEndpoint = "http://sentinel-pdp-grpc-headless:8081";
    opts.Transport = SentinelTransportMode.Grpc;
    opts.DefaultAppId = "app_billing";
    opts.ApiKey = builder.Configuration["Sentinel:ApiKey"];
});

builder.Services
    .AddGraphQLServer()
    .AddQueryType<BillingQuery>()
    .AddMutationType<BillingMutation>()
    .AddSentinelGraphqlAuthorization(opts =>
    {
        opts.AppId = "app_billing";
        // Optional: extract tenantId from ClaimsPrincipal or HTTP headers
        opts.TenantIdResolver = ctx => ctx.ContextData.TryGetValue("TenantId", out var t) ? t?.ToString() : null;
    });
```

### Guarding Types & Mutations

```csharp
public sealed class InvoiceRecord
{
    public string Id { get; init; } = "";

    [SentinelAuthorize("ReadAmount", "Invoice")]
    public decimal Amount { get; init; }

    // Denied users receive `null` for InternalNotes instead of failing the whole query
    [SentinelAuthorize("ReadInternalNotes", "Invoice", OnDeny = SentinelDenyBehavior.Null)]
    public string? InternalNotes { get; init; }
}

public sealed class BillingMutation
{
    [SentinelAuthorize("Approve", "Invoice", ResourceIdArgument = "id")]
    public Task<InvoiceRecord> ApproveInvoiceAsync(string id) => _billing.ApproveAsync(id);
}
```

---

## 4. Python, Rust & Java GraphQL Server Patterns

Every Sentinel SDK exposes `canBatch` / `can_batch`, so you can plug the exact same **per-request DataLoader + `CheckCanBatch`** pattern into Python, Rust, and Java GraphQL frameworks with ~30 lines of glue code (and the same design serves as the blueprint for dedicated community/SDK packages):

### Python — Strawberry GraphQL (`sentinel-authz` + `DataLoader`)

Use Strawberry's built-in `DataLoader` + `BasePermission` so concurrent field checks across a list query batch into one `sentinel.authz.can_batch(...)` call:

```python
import strawberry
from strawberry.dataloader import DataLoader
from strawberry.permission import BasePermission
from sentinel_authz import SentinelClient

def make_sentinel_loader(sentinel: SentinelClient, user_id: str, tenant_id: str | None = None):
    async def batch_fn(keys: list[tuple[str, str, str]]) -> list[bool]:
        items = [
            {"correlationId": f"py-{i}", "action": act, "resource": {"type": rtype, "id": rid}}
            for i, (act, rtype, rid) in enumerate(keys)
        ]
        res = sentinel.authz.can_batch({
            "principal": {"type": "User", "id": user_id},
            "tenantId": tenant_id,
            "items": items,
        })
        by_id = {r["correlationId"]: r["allowed"] for r in res["results"]}
        return [by_id.get(f"py-{i}", False) for i in range(len(keys))]

    return DataLoader(load_fn=batch_fn)

class SentinelPermission(BasePermission):
    message = "Access denied by Sentinel policy"
    def __init__(self, action: str, resource_type: str, id_arg: str = "id"):
        self.action = action
        self.resource_type = resource_type
        self.id_arg = id_arg

    async def has_permission(self, source, info, **kwargs) -> bool:
        rid = str(kwargs.get(self.id_arg) or getattr(source, "id", "_root"))
        return await info.context["sentinel_loader"].load((self.action, self.resource_type, rid))
```

### Rust — `async-graphql` (`sentinel-authz` + `DataLoader` + `Guard`)

Implement `async_graphql::dataloader::Loader<AuthzKey>` backed by `sentinel.authz().can_batch(...)` and enforce it declaratively with `#[graphql(guard = "SentinelGuard::new(...)")]`:

```rust
use async_graphql::{dataloader::*, Context, Guard, Result, Error};
use std::collections::HashMap;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuthzKey {
    pub principal_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
}

pub struct SentinelAuthzLoader {
    pub client: std::sync::Arc<sentinel_authz::SentinelClient>,
}

impl Loader<AuthzKey> for SentinelAuthzLoader {
    type Value = bool;
    type Error = std::sync::Arc<String>;

    async fn load(&self, keys: &[AuthzKey]) -> Result<HashMap<AuthzKey, bool>, Self::Error> {
        // Group by principal_id, call self.client.authz().can_batch(...) once per tick,
        // and map correlationId -> bool (fail-closed on missing entries).
        todo!("delegate to sentinel_authz::SentinelClient::authz().can_batch()")
    }
}

pub struct SentinelGuard { pub action: &'static str, pub resource_type: &'static str }

impl Guard for SentinelGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        let loader = ctx.data_unchecked::<DataLoader<SentinelAuthzLoader>>();
        let user_id = ctx.data_unchecked::<String>().clone();
        let allowed = loader
            .load_one(AuthzKey {
                principal_id: user_id,
                action: self.action.into(),
                resource_type: self.resource_type.into(),
                resource_id: "_root".into(),
            })
            .await
            .map_err(|e| Error::new(format!("Sentinel error: {e}")))?
            .unwrap_or(false);
        if allowed { Ok(()) } else { Err(Error::new("FORBIDDEN")) }
    }
}
```

### Java — Spring for GraphQL / Netflix DGS (`BatchLoaderRegistry`)

Register a request-scoped `MappedBatchLoader` on Spring's `BatchLoaderRegistry` (or Netflix DGS `@DgsDataLoader`) that batches `AuthzCheckKey` objects into a single `sentinelClient.authz().canBatch(...)` gRPC call:

```java
batchLoaderRegistry.forTypePair(AuthzCheckKey.class, Boolean.class)
    .registerMappedBatchLoader((keys, env) -> {
        var keyList = List.copyOf(keys);
        var items = IntStream.range(0, keyList.size())
            .mapToObj(i -> new CanBatchItem("java-" + i, keyList.get(i).action(),
                new ResourceInput(keyList.get(i).resourceType(), keyList.get(i).resourceId())))
            .toList();
        var resp = sentinelClient.authz().canBatch(
            new CanBatchRequest(currentPrincipal(env), items, currentTenantId(env)));
        var byCid = resp.results().stream()
            .collect(Collectors.toMap(CanBatchItemResult::correlationId, CanBatchItemResult::allowed));
        Map<AuthzCheckKey, Boolean> out = new HashMap<>();
        for (int i = 0; i < keyList.size(); i++) {
            out.put(keyList.get(i), Boolean.TRUE.equals(byCid.get("java-" + i)));
        }
        return Mono.just(out);
    });
```

| Language / Ecosystem | Package / Pattern | Status |
| --- | --- | --- |
| **Any Language (Zero-Code)** | `sentinel-proxy` native `graphql` route (AST + `CheckCanBatch` + introspection/depth guardrails) | **Built-in (`proxy/sentinel-proxy`)** |
| **Node.js / TypeScript** | `@sentinel-authz/graphql` (Apollo Server v4, Yoga, Mercurius, Envelop) | **Included (`sdks/nodejs-graphql`)** |
| **.NET (C#)** | `Sentinel.Authz.HotChocolate` (`[SentinelAuthorize]` + GreenDonut `BatchDataLoader`) | **Included (`sdks/dotnet/Sentinel.Authz.HotChocolate`)** |
| **Python / Rust / Java** | Strawberry `DataLoader` · `async-graphql` `Loader`+`Guard` · Spring/DGS `BatchLoaderRegistry` | **Documented patterns above** (uses existing SDK `canBatch`) |

