# Tool Schemas — T-TRAXX Delhivery MCP V1.3

Date: 2026-12-21 IST

## Schema Integrity Policy

This gateway **does not invent upstream arguments**. On `tools/list`, `src/mcp-handler.ts` forwards the exact `inputSchema` returned by the upstream DelhiveryOne MCP server (`https://mcp-client.delhivery.com/mcp`) for all 22 official tools.

- **Verified fact:** All 22 tool names were confirmed from live upstream Cloudflare logs during V1.2.
- **Verified fact:** `src/upstream-client.ts` caches upstream `tools/list` responses (including their exact `inputSchema`) for 5 minutes per isolate.
- **Verified fact:** For the 5 operational mutation tools, `src/mcp-handler.ts` prefixes the description with `[REQUIRES OWNER CONFIRMATION]` and strips the internal `_owner_confirmation` token before forwarding arguments upstream.
- **Assumption / pending live inspection:** Because this offline build environment does not hold production Delhivery credentials, the full JSON schemas for tools #6–#22 must be captured from a live authenticated `tools/list` call after ChatGPT reviews and deploys V1.3.

## Internal Confirmation Envelope (Mutations Only)

For the 5 mutation tools, callers must include:
```json
{
  "_owner_confirmation": "<nonce>.<expiresAtMs>.<hmacSha256Hex>"
}
```
This field is **never** forwarded to DelhiveryOne; it is verified and stripped by `src/mutation-guard.ts`.
