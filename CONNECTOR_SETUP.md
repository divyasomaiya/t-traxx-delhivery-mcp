# Connector Setup & Authentication Compatibility

## Authentication Compatibility Matrix (`GATEWAY_API_KEY`)

| Platform | Custom Header Support (`Authorization: Bearer` / `X-API-Key`) | Compatible with V1.0 `GATEWAY_API_KEY`? | Notes |
|---|---|---|---|
| **Google Antigravity** | Yes (MCP config JSON `headers`) | **Yes** | Configure `url` + `headers.Authorization: "Bearer <GATEWAY_API_KEY>"`. |
| **Claude Code / Desktop (via config)** | Yes (`headers` in MCP JSON config) | **Yes** | Works with `Authorization: Bearer <GATEWAY_API_KEY>` or `X-API-Key`. |
| **claude.ai Web Custom Connectors** | Limited / OAuth-oriented | **Partial / OAuth recommended** | Web connector UI primarily expects OAuth 2.0 (with PKCE) for authenticated remote MCP servers. |
| **ChatGPT Custom MCP Connectors** | No static Bearer header field in web UI | **No (OAuth required for web UI)** | ChatGPT remote MCP connectors require OAuth 2.0 (or no-auth, which is **disallowed** for this gateway). |

> **Security rule**: Never remove authentication or expose an unauthenticated Delhivery endpoint as a workaround for web connector UIs. For ChatGPT and claude.ai web UIs, add a standards-compliant OAuth 2.0 layer (e.g., Cloudflare Workers OAuth Provider / PKCE) in V1.1.

## Protocol & Transport Notes

- **Supported**: Stateless Streamable HTTP `POST /mcp` returning `application/json` (JSON-RPC 2.0 methods: `initialize`, `ping`, `notifications/initialized`, `tools/list`, `tools/call`).
- **Not yet implemented**: Persistent SSE stream on `GET /mcp` and OAuth 2.0 discovery endpoints (`/.well-known/oauth-authorization-server`, `/authorize`, `/token`).

## Example Client Configuration (Header-Capable Clients)

```json
{
  "mcpServers": {
    "t-traxx-delhivery": {
      "url": "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer ${GATEWAY_API_KEY}"
      }
    }
  }
}
```
