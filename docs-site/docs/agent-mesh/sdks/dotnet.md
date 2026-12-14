---
id: dotnet
title: .NET (C#) SDK — Agent Mesh Integration
sidebar_label: .NET / C# (ASP.NET Core)
---

# .NET (C#) SDK: Sentinel Agent Mesh Integration

This page documents every record, exception, constant, and method in `Sentinel.Authz.Sdk` for Sentinel Agent Mesh, followed by complete **Orchestrator** and **ASP.NET Core Specialist** examples with line-by-line explanations.

---

## 1. Install

```bash
dotnet add package Sentinel.Authz.Sdk
```

---

## 2. API Reference (`Sentinel.Authz.Sdk`)

### Exceptions & Constants
- **`public sealed class DelegationException(string message) : Exception(message)`**: Thrown fail-closed on missing/malformed headers, invalid `CryptographicOperations.FixedTimeEquals` HMAC-SHA256 verification, expired tokens, invocation cycles, or depth overflows.
- **`AgentDelegationChain.HeaderName = "X-Sentinel-Delegation"`**: Canonical HTTP header name.

### `public sealed record AgentDelegationChain`
Immutable C# `record` representing a signed agent delegation chain, serialized using `snake_case` JSON property names for 100% cross-language parity.

#### Properties
| Property | Type | JSON Wire Name | Description |
| :--- | :--- | :--- | :--- |
| `RootPrincipal` | `string` | `root_principal` | Originating human or system principal |
| `OriginRole` | `string` | `origin_role` | Originating caller role checked against `AllowedOriginRoles` |
| `TenantId` | `string` | `tenant_id` | Tenant boundary enforced by Cedar guardrails |
| `WorkflowId` | `string` | `workflow_id` | Active workflow/session ID |
| `DelegationDepth` | `int` | `delegation_depth` | Current hop count (`0` at root) |
| `MaxDepth` | `int` | `max_depth` | Hard upper bound on hop count |
| `AgentChain` | `IReadOnlyList<string>` | `agent_chain` | Ordered list of agents traversed |
| `AllowedScopes` | `IReadOnlyList<string>` | `allowed_scopes` | Currently permitted actions after attenuation |
| `HitlApproved` | `bool` | `hitl_approved` | Whether human-in-the-loop approval is active |
| `ExpiresAtUnix` | `long` | `expires_at_unix` | Unix epoch seconds expiration |

#### Methods
| Method | Parameters & Returns | Behavior |
| :--- | :--- | :--- |
| **`AgentDelegationChain.Start(...)`** | `(string rootPrincipal, string originRole, string tenantId, string workflowId, IEnumerable<string>? allowedScopes = null, int maxDepth = 3, int ttlSeconds = 900, bool hitlApproved = false)` → `AgentDelegationChain` | Creates a Hop-0 chain, deduplicates scopes, and enforces `maxDepth >= 1` and `ttlSeconds >= 30`. |
| **`.NextHop(...)`** | `(string callingAgentId, IEnumerable<string>? attenuateScopes = null, bool? hitlApproved = null)` → `AgentDelegationChain` | Increments `DelegationDepth`, appends `callingAgentId` to `AgentChain`, and intersects `AllowedScopes` with `attenuateScopes`. Throws `DelegationException` on cycle or depth overflow. |
| **`.Sign(secret)`** | `string` or `byte[]` → `string` | Encodes JSON as `base64url` and signs with `HMACSHA256.HashData`. |
| **`.ToHeaders(secret)`** | `string` → `Dictionary<string, string>` | Returns a case-insensitive header dictionary containing `X-Sentinel-Delegation`. |
| **`AgentDelegationChain.Verify(...)`** | `(string token, string\|byte[] secret, long? nowUnix = null)` → `AgentDelegationChain` | Performs constant-time signature check (`CryptographicOperations.FixedTimeEquals`), validates expiry and `DelegationDepth <= MaxDepth`. |
| **`AgentDelegationChain.FromHeaders(...)`** | `(IDictionary<string, string> headers, string secret)` → `AgentDelegationChain` | Case-insensitively extracts `X-Sentinel-Delegation` and calls `Verify(...)`. |
| **`.ToSentinelContext(delegationSigned)`** | `(bool delegationSigned = true)` → `Dictionary<string, object?>` | Emits the Cedar `context` map (`delegation_depth` as `long` for Cedar `Long` compatibility) for `SentinelClient.CanAsync(...)`. |

---

## 3. Orchestrator Agent Example (Outbound `HttpClient`)

```csharp
using System.Net.Http.Json;                                          // Line 1
using Sentinel.Authz.Sdk;                                            // Line 2

var delegationSecret = Environment.GetEnvironmentVariable("SENTINEL_DELEGATION_SECRET")!; // Line 4
var agentKey = Environment.GetEnvironmentVariable("SENTINEL_AGENT_KEY")!; // Line 5

var root = AgentDelegationChain.Start(                               // Line 7
    rootPrincipal: "User::alice",                                    // Line 8
    originRole: "admin",                                             // Line 9
    tenantId: "tenant_acme",                                         // Line 10
    workflowId: "wf_900",                                            // Line 11
    allowedScopes: ["order_work", "get_update", "invoke_tool"],      // Line 12
    maxDepth: 3,                                                     // Line 13
    ttlSeconds: 600,                                                 // Line 14
    hitlApproved: true);                                             // Line 15

var hop1 = root.NextHop(                                             // Line 17
    "support-orchestrator",                                          // Line 18
    attenuateScopes: ["invoke_tool"]);                               // Line 19

using var http = new HttpClient();                                   // Line 21
using var req = new HttpRequestMessage(                              // Line 22
    HttpMethod.Post, "https://billing-agent.internal/mcp")           // Line 23
{
    Content = JsonContent.Create(new                                 // Line 25
    {
        jsonrpc = "2.0",                                             // Line 27
        id = 101,                                                    // Line 28
        method = "tools/call",                                       // Line 29
        @params = new { name = "issue_refund", arguments = new { invoice_id = "inv_42" } } // Line 30
    })
};

req.Headers.Add("X-Sentinel-Agent-Key", agentKey);                   // Line 34
req.Headers.Add("X-Sentinel-Agent-Id", "support-orchestrator");      // Line 35
foreach (var kv in hop1.ToHeaders(delegationSecret))                 // Line 36
{
    req.Headers.Add(kv.Key, kv.Value);                               // Line 38
}

var resp = await http.SendAsync(req);                                // Line 41
Console.WriteLine(await resp.Content.ReadAsStringAsync());           // Line 42
```

### Line-by-Line Explanation (Orchestrator)
- **Lines 4–5**: Loads the HMAC delegation secret and the orchestrator's Sentinel M2M API Key.
- **Lines 7–15 (`AgentDelegationChain.Start`)**: Initializes a Hop-0 immutable `AgentDelegationChain` bound to `User::alice`, `admin`, `tenant_acme`, `wf_900`, and `hitlApproved: true`.
- **Lines 17–19 (`root.NextHop`)**: Creates Hop 1 (`DelegationDepth = 1`, `AgentChain = ["support-orchestrator"]`) and strictly narrows `AllowedScopes` to `["invoke_tool"]`.
- **Lines 21–32**: Builds a standard MCP `tools/call` JSON-RPC request targeting `billing-agent`.
- **Lines 34–39**: Attaches the agent's M2M key, agent ID, and signed `X-Sentinel-Delegation` header via `hop1.ToHeaders(delegationSecret)`.

---

## 4. Specialist Agent Example (ASP.NET Core Minimal API)

```csharp
using System.Text.Json;                                              // Line 1
using Sentinel.Authz.Sdk;                                            // Line 2

var builder = WebApplication.CreateBuilder(args);                    // Line 4
var delegationSecret = builder.Configuration["SENTINEL_DELEGATION_SECRET"]!; // Line 5

builder.Services.AddSingleton(_ => new SentinelClient(new SentinelClientOptions // Line 7
{
    BaseUrl = builder.Configuration["SENTINEL_PDP_URL"]!,            // Line 9
    AppId = "app_ai_mesh",                                           // Line 10
    ApiKey = builder.Configuration["SENTINEL_PROXY_API_KEY"]!        // Line 11
}));

var app = builder.Build();                                           // Line 14

app.MapPost("/mcp", async (                                          // Line 16
    HttpContext ctx, JsonElement body,                               // Line 17
    SentinelClient sentinel, CancellationToken ct) =>                // Line 18
{
    var rpcId = body.TryGetProperty("id", out var idProp) ? idProp.Clone() : (JsonElement?)null; // Line 20
    var toolName = body.GetProperty("params").GetProperty("name").GetString() ?? ""; // Line 21
    var callerAgent = ctx.Request.Headers["X-Sentinel-Agent-Id"].FirstOrDefault() ?? ""; // Line 22

    AgentDelegationChain chain;                                      // Line 24
    try                                                              // Line 25
    {
        var hdrDict = ctx.Request.Headers.ToDictionary(              // Line 27
            h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase); // Line 28
        chain = AgentDelegationChain.FromHeaders(hdrDict, delegationSecret); // Line 29
    }
    catch (DelegationException ex)                                   // Line 31
    {
        return Results.Json(                                         // Line 33
            new { jsonrpc = "2.0", id = rpcId, error = new { code = -32003, message = ex.Message } }, // Line 34
            statusCode: StatusCodes.Status403Forbidden);             // Line 35
    }

    var decision = await sentinel.CanAsync(new CanRequest(           // Line 38
        Principal: new PrincipalInput("Agent", callerAgent),         // Line 39
        Action: "invoke_tool",                                       // Line 40
        Resource: new ResourceInput("AgentInterface", $"billing-agent/{toolName}"), // Line 41
        Context: chain.ToSentinelContext(delegationSigned: true)), ct); // Line 42

    if (!decision.Allowed)                                           // Line 44
    {
        return Results.Json(                                         // Line 46
            new { jsonrpc = "2.0", id = rpcId, error = new { code = -32003, message = "Denied by Sentinel Agent Mesh" } }, // Line 47
            statusCode: StatusCodes.Status403Forbidden);             // Line 48
    }

    return Results.Ok(new { jsonrpc = "2.0", id = rpcId, result = new { ok = true, workflowId = chain.WorkflowId } }); // Line 51
});

app.Run();                                                           // Line 54
```

### Line-by-Line Explanation (Specialist)
- **Lines 7–12**: Registers a thread-safe singleton `SentinelClient` in ASP.NET Core DI.
- **Lines 20–22**: Extracts JSON-RPC `id`, MCP tool name (`params.name`), and caller agent ID.
- **Lines 24–36 (`AgentDelegationChain.FromHeaders`)**: Verifies the HMAC-SHA256 signature using constant-time comparison, checks expiry, and checks depth bounds. Catches `DelegationException` and returns HTTP `403` + JSON-RPC `-32003`.
- **Lines 38–42 (`sentinel.CanAsync`)**: Evaluates the compiled Cedar policy using `chain.ToSentinelContext(delegationSigned: true)`, passing `delegation_depth` as a 64-bit `long` (required by Cedar's `Long` type).
- **Lines 44–51**: Rejects denied calls fail-closed; executes the tool only on `decision.Allowed == true`.
