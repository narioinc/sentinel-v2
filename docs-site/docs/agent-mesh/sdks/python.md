---
id: python
title: Python SDK — Agent Mesh Integration
sidebar_label: Python (FastAPI / LangGraph)
---

# Python SDK: Sentinel Agent Mesh Integration

This page documents every class, constant, exception, and method in `sentinel_authz.delegation`, followed by complete **Orchestrator** and **Specialist** examples with line-by-line explanations.

---

## 1. Install

```bash
pip install sentinel-authz fastapi httpx uvicorn
```

---

## 2. API Reference (`sentinel_authz`)

### Constants & Exceptions
- **`DELEGATION_HEADER = "X-Sentinel-Delegation"`**: Canonical HTTP header name carrying the signed delegation chain.
- **`class DelegationError(ValueError)`**: Raised fail-closed whenever a token is malformed, fails constant-time HMAC-SHA256 verification, is expired (`now > expires_at_unix`), exceeds `max_depth`, or contains an invocation loop (`calling_agent_id` already in `agent_chain`).

### `class DelegationChain` (Frozen Dataclass)
Immutable value object representing a signed agent-to-agent delegation chain.

#### Attributes
| Attribute | Type | Description |
| :--- | :--- | :--- |
| `root_principal` | `str` | Originating human or system principal (e.g., `"User::alice"`) |
| `origin_role` | `str` | Role of the originating caller checked against `AllowedOriginRoles` |
| `tenant_id` | `str` | Tenant ID enforced by cross-tenant isolation guardrails |
| `workflow_id` | `str` | Active workflow/session ID enforced by workflow-scoped rules |
| `delegation_depth` | `int` | Number of agent hops taken so far (`0` at root) |
| `max_depth` | `int` | Hard upper bound on hop count |
| `agent_chain` | `tuple[str, ...]` | Immutable ordered tuple of agent IDs that have handled this chain |
| `allowed_scopes` | `tuple[str, ...]` | Immutable tuple of currently permitted actions |
| `hitl_approved` | `bool` | `True` if a human approved high-risk elevation for this chain |
| `expires_at_unix` | `int` | Unix epoch seconds when the token expires |

#### Methods
| Method | Parameters & Returns | Behavior |
| :--- | :--- | :--- |
| **`DelegationChain.start(...)`** | `*, root_principal, origin_role, tenant_id, workflow_id, allowed_scopes=(...), max_depth=3, ttl_seconds=900, hitl_approved=False` → `DelegationChain` | Creates a Hop-0 root chain. Validates non-empty `root_principal` and `max_depth >= 1`; deduplicates `allowed_scopes` and clamps `ttl_seconds >= 30`. |
| **`.next_hop(calling_agent_id, *, attenuate_scopes=None, hitl_approved=None)`** | `str, Sequence[str] \| None, bool \| None` → `DelegationChain` | Returns a new `DelegationChain` with `delegation_depth + 1` and `calling_agent_id` appended to `agent_chain`. Raises `DelegationError` on cycle or depth overflow. If `attenuate_scopes` is passed, computes the **strict set intersection** so downstream agents can never widen scopes. |
| **`.sign(secret)`** | `str \| bytes` → `str` | Serializes payload to compact JSON, base64url-encodes it, and signs with HMAC-SHA256 (`"<payload_b64>.<sig_b64>"`). |
| **`.to_headers(secret)`** | `str \| bytes` → `dict[str, str]` | Convenience wrapper returning `{"X-Sentinel-Delegation": self.sign(secret)}`. |
| **`DelegationChain.verify(token, secret, *, now_unix=None)`** | `str, str \| bytes, int \| None` → `DelegationChain` | Performs constant-time `hmac.compare_digest` verification, parses JSON, checks `now <= expires_at_unix` and `delegation_depth <= max_depth`. Raises `DelegationError` on any violation. |
| **`DelegationChain.from_headers(headers, secret)`** | `Mapping[str, str], str \| bytes` → `DelegationChain` | Case-insensitively extracts `X-Sentinel-Delegation` from HTTP headers (works with FastAPI/Starlette/Flask/Django) and calls `verify(...)`. |
| **`.to_sentinel_context(*, delegation_signed=True)`** | `bool` → `dict[str, Any]` | Emits the exact Cedar `context` dictionary (`workflow_id`, `delegation_depth`, `origin_role`, `hitl_approved`, `delegation_signed`, `root_principal`, `agent_chain`, `allowed_scopes`) expected by `SentinelClient.check_can(...)`. |

### Related `SentinelClient` Classes Used at Runtime
- **`SentinelClientOptions(base_url, app_id, api_key)`**: Configures the PDP endpoint, application scope, and API key.
- **`CanRequest(principal, action, resource, context)`**: Authorization check payload passed to `sentinel.check_can(...)`.
- **`PrincipalInput(type="Agent", id=...)`** & **`ResourceInput(type="AgentInterface", id=...)`**: Strongly typed Cedar entity UIDs.

---

## 3. Orchestrator Agent Example (Outbound Call)

```python
import os                                                            # Line 1
import httpx                                                         # Line 2
from sentinel_authz import DelegationChain                           # Line 3

DELEGATION_SECRET = os.environ["SENTINEL_DELEGATION_SECRET"]         # Line 5
ORCHESTRATOR_KEY = os.environ["SENTINEL_AGENT_KEY"]                  # Line 6

async def dispatch_to_research_agent(                                # Line 8
    user_id: str, user_role: str, tenant_id: str,                    # Line 9
    workflow_id: str, query: str,                                    # Line 10
):
    root = DelegationChain.start(                                    # Line 12
        root_principal=f"User::{user_id}",                           # Line 13
        origin_role=user_role,                                       # Line 14
        tenant_id=tenant_id,                                         # Line 15
        workflow_id=workflow_id,                                     # Line 16
        allowed_scopes=["order_work", "get_update", "invoke_tool"],  # Line 17
        max_depth=3,                                                 # Line 18
        ttl_seconds=600,                                             # Line 19
    )

    hop1 = root.next_hop(                                            # Line 22
        "support-orchestrator",                                      # Line 23
        attenuate_scopes=["order_work", "get_update"],               # Line 24
    )

    headers = {                                                      # Line 27
        "X-Sentinel-Agent-Key": ORCHESTRATOR_KEY,                    # Line 28
        "X-Sentinel-Agent-Id": "support-orchestrator",               # Line 29
        **hop1.to_headers(DELEGATION_SECRET),                        # Line 30
    }

    payload = {                                                      # Line 33
        "jsonrpc": "2.0",                                            # Line 34
        "id": "req-1",                                               # Line 35
        "method": "tasks/send",                                      # Line 36
        "params": {                                                  # Line 37
            "id": f"task-{workflow_id}",                             # Line 38
            "sessionId": workflow_id,                                # Line 39
            "metadata": {"skill": "tasks_send", "query": query},     # Line 40
        },
    }

    async with httpx.AsyncClient(timeout=10.0) as client:            # Line 44
        resp = await client.post(                                    # Line 45
            "https://research-agent.internal/a2a",                   # Line 46
            json=payload,                                            # Line 47
            headers=headers,                                         # Line 48
        )
        resp.raise_for_status()                                      # Line 50
        return resp.json()                                           # Line 51
```

### Line-by-Line Explanation (Orchestrator)
- **Lines 5–6**: Loads the shared HMAC-SHA256 delegation secret (mounted from Vault/K8s Secret) and the orchestrator's Sentinel M2M Key (minted via **Agent Mesh → Issue Key**).
- **Lines 12–20 (`DelegationChain.start`)**: Anchors the chain to the originating human (`User::alice`), their role (`origin_role`), tenant (`tenant_id`), and active workflow (`workflow_id`). Sets a hard 3-hop ceiling (`max_depth=3`) and 10-minute expiration (`ttl_seconds=600`).
- **Lines 22–25 (`root.next_hop`)**: Advances `delegation_depth` from `0 → 1`, appends `"support-orchestrator"` to `agent_chain`, and **strictly narrows** `allowed_scopes` from `["order_work", "get_update", "invoke_tool"]` down to `["order_work", "get_update"]` — preventing `research-agent` from ever invoking tools downstream.
- **Lines 27–31 (`headers`)**: Attaches the agent's M2M identity (`X-Sentinel-Agent-Key`, `X-Sentinel-Agent-Id`) alongside the HMAC-signed `X-Sentinel-Delegation` header generated by `hop1.to_headers(...)`.
- **Lines 33–42 (`payload`)**: Standard A2A JSON-RPC `tasks/send` body. `sessionId` and `metadata.skill` align with `sentinel-proxy`'s A2A parser if the call traverses a proxy.
- **Lines 44–51**: Sends the request over HTTPS to the specialist agent (or its `sentinel-proxy` sidecar).

---

## 4. Specialist Agent Example (FastAPI Inbound Verification)

```python
import os                                                            # Line 1
from fastapi import FastAPI, Request                                 # Line 2
from fastapi.responses import JSONResponse                           # Line 3
from sentinel_authz import (                                         # Line 4
    CanRequest, DelegationChain, DelegationError,                    # Line 5
    PrincipalInput, ResourceInput, SentinelClient,                   # Line 6
    SentinelClientOptions,                                           # Line 7
)

app = FastAPI()                                                      # Line 10
DELEGATION_SECRET = os.environ["SENTINEL_DELEGATION_SECRET"]         # Line 11

sentinel = SentinelClient(                                           # Line 13
    SentinelClientOptions(                                           # Line 14
        base_url=os.environ["SENTINEL_PDP_URL"],                     # Line 15
        app_id="app_ai_mesh",                                        # Line 16
        api_key=os.environ["SENTINEL_PROXY_API_KEY"],                # Line 17
    )
)

@app.post("/a2a")                                                    # Line 21
async def handle_a2a_task(request: Request):                         # Line 22
    body = await request.json()                                      # Line 23
    rpc_id = body.get("id")                                          # Line 24
    caller_agent = request.headers.get("x-sentinel-agent-id", "")    # Line 25

    try:                                                             # Line 27
        chain = DelegationChain.from_headers(                        # Line 28
            request.headers, DELEGATION_SECRET                       # Line 29
        )
    except DelegationError as exc:                                   # Line 31
        return JSONResponse(                                         # Line 32
            status_code=403,                                         # Line 33
            content={                                                # Line 34
                "jsonrpc": "2.0", "id": rpc_id,                      # Line 35
                "error": {"code": -32003, "message": str(exc)},      # Line 36
            },
        )

    decision = sentinel.check_can(                                   # Line 40
        CanRequest(                                                  # Line 41
            principal=PrincipalInput(type="Agent", id=caller_agent), # Line 42
            action="order_work",                                     # Line 43
            resource=ResourceInput(                                  # Line 44
                type="AgentInterface",                               # Line 45
                id="research-agent/tasks_send",                      # Line 46
            ),
            context=chain.to_sentinel_context(                       # Line 48
                delegation_signed=True                               # Line 49
            ),
        )
    )

    if not decision.get("allowed", False):                           # Line 54
        return JSONResponse(                                         # Line 55
            status_code=403,                                         # Line 56
            content={                                                # Line 57
                "jsonrpc": "2.0", "id": rpc_id,                      # Line 58
                "error": {                                           # Line 59
                    "code": -32003,                                  # Line 60
                    "message": f"Denied: {caller_agent}",            # Line 61
                },
            },
        )

    return {"jsonrpc": "2.0", "id": rpc_id, "result": {"ok": True}}  # Line 66
```

### Line-by-Line Explanation (Specialist)
- **Lines 13–19**: Initializes a reusable `SentinelClient` pointing at Sentinel PDP (`HTTP` or `gRPC`) scoped to `app_ai_mesh`.
- **Lines 27–38 (`DelegationChain.from_headers`)**: Verifies the HMAC-SHA256 signature in constant time, confirms the token has not expired, and validates `delegation_depth <= max_depth`. Any forgery, expiry, or missing header immediately returns HTTP `403` with spec-compliant JSON-RPC error `-32003` — **never reaching agent business logic**.
- **Lines 40–52 (`sentinel.check_can`)**: Evaluates the application's published Agent Mesh Cedar policies. Passing `chain.to_sentinel_context(delegation_signed=True)` populates every context variable (`delegation_depth`, `origin_role`, `workflow_id`, `hitl_approved`, `delegation_signed`) required by Cedar guardrails and rules.
- **Lines 54–64**: Fails closed if Sentinel returns `allowed: false`, giving the calling LLM a clear denial reason.
- **Line 66**: Executes the specialist agent's task only after both cryptographic delegation verification and Cedar policy evaluation succeed.
