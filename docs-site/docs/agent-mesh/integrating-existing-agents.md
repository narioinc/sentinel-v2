---
id: integrating-existing-agents
title: Integrating Existing Agents (Antigravity, Cline, Codex, OpenCode)
sidebar_label: Existing Agents (AGY, Cline, Codex, OpenCode)
---

# Integrating Off-the-Shelf Coding & Autonomous Agents

You **do not need to fork or modify** existing coding and autonomous agents — such as **Google Antigravity (AGY)**, **Cline**, **OpenAI Codex CLI**, **OpenCode**, or **Cursor** — to bring them inside a **Sentinel Agent Mesh**.

All of these agents natively connect to external tools and peer agents via **MCP (Model Context Protocol)** over HTTP/Streamable HTTP/SSE. By routing their MCP server URLs through **`sentinel-proxy`** and assigning each agent a **Sentinel Agent M2M Key**, you gain full zero-trust Cedar enforcement with **zero changes to the agent binary**.

---

## How Zero-Code Integration Works

```mermaid
flowchart LR
    Agent["Antigravity / Cline / Codex / OpenCode"] -->|"MCP JSON-RPC (tools/call)\nHeader: X-Sentinel-Agent-Key"| Proxy["sentinel-proxy\n(MCP/A2A Gateway)"]
    Proxy -->|"1. Verify Agent Key\n2. Parse MCP tool name\n3. Auto-stamp X-Sentinel-Delegation"| PDP["Sentinel v2 PDP"]
    PDP -->|"ALLOW / DENY"| Proxy
    Proxy -->|"ALLOW: Forward + Signed Delegation"| Target["Target MCP Server / Peer Agent\n(deploy-agent, billing-agent, jira-mcp)"]
    Proxy -->|"DENY: JSON-RPC -32003 Forbidden"| Agent
```

### Proxy-Managed Delegation Chaining
Because off-the-shelf agents don't natively run the Sentinel SDK to sign `X-Sentinel-Delegation` headers, **`sentinel-proxy` handles delegation propagation automatically**:
1. **Hop 1 (`Cline → deploy-agent`)**: `sentinel-proxy` sees no incoming delegation header, mints a signed Hop 1 token (`depth: 1`, `agent_chain: ["cline-dev"]`), and attaches it to the upstream request.
2. **Hop 2 (`deploy-agent → db-migration-agent`)**: The next proxy verifies the HMAC-SHA256 signature, increments `depth: 2`, checks `maxGlobalDelegationDepth` and anti-loop rules, and forwards only if Cedar returns `ALLOW`.

---

## Drop-In Agent Configurations

### 1. Google Antigravity (AGY) & Cline (`mcp_config.json` / `cline_mcp_settings.json`)
Register the agent in Sentinel Agent Mesh (e.g., `antigravity-swe` or `cline-dev`), click **Issue Key**, and configure the remote MCP servers to point at `sentinel-proxy`:

```json
{
  "mcpServers": {
    "deploy-agent": {
      "url": "https://sentinel-proxy.internal/mcp/deploy-agent",
      "headers": {
        "X-Sentinel-Agent-Key": "${SENTINEL_AGENT_KEY}",
        "X-Sentinel-Agent-Id": "antigravity-swe"
      }
    },
    "billing-agent": {
      "url": "https://sentinel-proxy.internal/mcp/billing-agent",
      "headers": {
        "X-Sentinel-Agent-Key": "${SENTINEL_AGENT_KEY}",
        "X-Sentinel-Agent-Id": "antigravity-swe"
      }
    }
  }
}
```

### 2. OpenAI Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.deploy_agent]
url = "https://sentinel-proxy.internal/mcp/deploy-agent"
bearer_token_env_var = "SENTINEL_AGENT_KEY"

[mcp_servers.billing_agent]
url = "https://sentinel-proxy.internal/mcp/billing-agent"
bearer_token_env_var = "SENTINEL_AGENT_KEY"
```

### 3. OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "deploy-agent": {
      "type": "remote",
      "url": "https://sentinel-proxy.internal/mcp/deploy-agent",
      "headers": {
        "X-Sentinel-Agent-Key": "{env:SENTINEL_AGENT_KEY}",
        "X-Sentinel-Agent-Id": "opencode-refactor-bot"
      }
    }
  }
}
```

### 4. Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "deploy-agent": {
      "url": "https://sentinel-proxy.internal/mcp/deploy-agent",
      "headers": {
        "X-Sentinel-Agent-Key": "${env:SENTINEL_AGENT_KEY}",
        "X-Sentinel-Agent-Id": "cursor-ide-agent"
      }
    }
  }
}
```

---

## Graceful LLM Handling on Policy Denials

When an agent is prompt-injected (for example, by a malicious GitHub issue or README) into calling a high-impact tool like `deploy-agent / promote_to_prod`, `sentinel-proxy` blocks the request before it reaches the backend and returns a spec-compliant JSON-RPC 2.0 error:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "error": {
    "code": -32003,
    "message": "Sentinel Agent Mesh denied: Agent 'cline-dev' requires HITL approval to invoke 'deploy-agent/promote_to_prod'."
  }
}
```

Instead of crashing the agent session, the LLM reads the denial reason and can inform the developer — who can then approve a short-lived **JIT Break-Glass** elevation in Sentinel's Admin Console (Enterprise) if the action is legitimate.

---

## Securing Local `stdio` MCP Servers

When developers run local `stdio` MCP servers (such as database or cloud CLI MCP servers), raw production credentials often end up on laptops. With Sentinel Agent Mesh:
- Host shared sensitive MCP servers centrally behind **`sentinel-proxy`** using remote HTTP/SSE MCP transport.
- Developers receive only a revocable, policy-bound **Sentinel Agent Key** (or their personal OIDC JWT) — never raw database passwords or cloud admin keys.
- Revoking or quarantining the agent in Sentinel immediately cuts off access across every IDE and CLI agent.
