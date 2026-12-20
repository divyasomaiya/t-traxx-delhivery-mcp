# Multi-Platform Compatibility — T-TRAXX Delhivery MCP V1.3

Date: 2026-12-21 IST

**Remote MCP Endpoint:** `https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp`  
**Transport:** MCP Streamable HTTP (`@modelcontextprotocol/sdk` `WebStandardStreamableHTTPServerTransport`)  
**Auth:** OAuth 2.1 Authorization Code + PKCE (`/authorize`, `/token`, `/register`)

| Platform | Status | Configuration |
|---|---|---|
| **ChatGPT** | **Live-verified (V1.2)** | Connectors → Add custom MCP server → URL above → OAuth login with `OWNER_APPROVAL_KEY` |
| **Claude Remote (Web/Desktop)** | **Live-verified (V1.2)** | Settings → Connectors → Add custom connector → URL above → OAuth login |
| **Claude Desktop (local bridge)** | Supported | Use remote connector above (recommended) or `mcp-remote` pointing to the URL |
| **Gemini CLI** | Supported (HTTP MCP) | Add server in `~/.gemini/settings.json` with `httpUrl` set to the URL above |
| **Gemini Web / Mobile** | **User-confirmed setup (21 Dec 2026)** | Settings → Connected Apps → Custom Apps → Add custom app → URL above + OAuth. Exact mobile tool count, independent tool execution, and PC-off test pending. Guide: https://support.google.com/gemini/answer/17209137 |
| **Antigravity** | Supported | Configure remote HTTP MCP server URL in MCP settings |
| **Codex** | Supported (HTTP MCP) | Configure remote Streamable HTTP MCP server URL in Codex MCP config |

## Verification Test Prompt

After connecting any client, run:
1. `List available tools` → expect 22 tools (17 read/calculation + 5 tagged `[REQUIRES OWNER CONFIRMATION]`).
2. `Check my Delhivery wallet balance` → calls `get-wallet-details` (read-only).
3. Do **not** test mutation tools with real shipment data.
