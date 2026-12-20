# Silver Touch / T-TRAXX Delhivery MCP V1.3 — User Manual

Updated 21 December 2026 IST. Production source commit `0bd8f65`. Documentation only; no deployment changes.

Source: Notion master page `https://app.notion.com/43c8373bc0118105b67de97930e93e97` (fetched 2026-12-20T20:56:14.804Z).

## Connection details

- Remote Streamable HTTP MCP: https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp
- Health: https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/health
- OAuth 2.1 with PKCE; use the owner key only on the genuine gateway browser authorization page, never in chat.
- Remote hosting does not require the office PC to stay on. Local stdio requires a running host and internet for Delhivery.
- 22 tools deployed; 17 read/calculation tools user-confirmed working before V1.3 deployment; wallet verified after V1.3. Five write tools require write scope and owner approval; live execution not verified. Gemini setup user-confirmed, tool execution not independently verified.

## ChatGPT — online (web, desktop, mobile)

1. Open Settings > Apps/Connectors on web; enable developer mode if required and available for your plan.
2. Create custom app/connector, name `Silver Touch — Delhivery One`, enter remote URL above and choose OAuth.
3. Complete browser authorization; select the connected app in a new chat and ask for wallet balance.
4. Refresh tools after upgrades. On mobile use the same account and select the app if available. PC-off test remains pending.

Local: ChatGPT consumer app cannot directly launch a local stdio process. Use hosted gateway instead; no `localhost` URL in cloud connector.

## Claude — online

1. Open Claude Settings > Connectors > Add custom connector (if available).
2. Enter name and remote URL, connect and complete OAuth in browser.
3. Enable connector in a new conversation and test wallet. Reload tools after upgrades. Mobile availability depends on account/client; PC-off test pending.

Remote Claude was live verified on V1.2.

## Claude Desktop — local Windows (verified official adapter)

1. Install `uv` using official instructions: https://docs.astral.sh/uv/getting-started/installation/
2. Run in PowerShell: `uv python install 3.12` and `uv python find 3.12`.
3. Claude Desktop Settings > Developer > Edit Config; use the actual config editor (previous installation used `LOCALAPPDATA/Claude-Data`).
4. Merge the following entry into existing `mcpServers`; replace placeholders privately with original Delhivery dashboard MCP credentials. Do not overwrite other servers.

```json
{
  "mcpServers": {
    "delhivery-one": {
      "command": "uvx",
      "args": [
        "--python",
        "3.12",
        "d1-mcp-mint@latest"
      ],
      "env": {
        "D1_CLIENT_ID": "<YOUR_CLIENT_ID>",
        "D1_CLIENT_SECRET": "<YOUR_CLIENT_SECRET>",
        "D1_AUTH_URL": "https://ucp-auth.delhivery.com/holyknight",
        "D1_REALM": "<YOUR_REALM>",
        "D1_CLIENT_CMS": "<YOUR_CLIENT_CMS>",
        "D1_MCP_URL": "https://mcp-client.delhivery.com/mcp"
      }
    }
  }
}
```

5. Quit Claude completely and restart. Test wallet. If `uvx` not found, use its absolute executable path. Python 3.15 failed previously; use 3.12.

Important: direct official adapter bypasses custom gateway approval safeguards; use it only for read operations. Do not assume its tool inventory equals gateway policy. Remote connector recommended for operational actions.

## Gemini — online web/mobile

1. Open https://gemini.google.com/ in browser, sign in.
2. Settings > Connected Apps > Custom Apps > Add custom app, if available (labels/eligibility vary).
3. Enter remote URL and OAuth; authorize in browser. Leave optional advanced credentials blank initially if dynamic registration works.
4. Open Gemini mobile with same account, select connected app if exposed, ask wallet balance.

User confirmed setup on 21 Dec; exact mobile tool count and PC-off test pending. Prior repository compatibility note predates this confirmation. Google guide: https://support.google.com/gemini/answer/17209137

## Gemini — local CLI (candidate, not live verified)

Install Gemini CLI using its official instructions. Merge into `~/.gemini/settings.json` (Windows: `%USERPROFILE%/.gemini/settings.json`):

```json
{
  "mcpServers": {
    "delhivery-one": {
      "httpUrl": "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp"
    }
  }
}
```

Restart CLI, inspect `/mcp` and complete OAuth if supported. This is a local client using remote server. For a true local stdio server use the Claude Desktop `mcpServers` entry above if supported by your CLI version; direct adapter is read-only by usage policy, not enforced by our gateway.

## Antigravity — local workspace

1. Open a writable project folder, not `System32`. Existing Windows repo: `%USERPROFILE%/Projects/t-traxx-delhivery-mcp`.
2. Open MCP settings / Manage MCP Servers / raw configuration editor (labels vary).
3. Merge the official stdio entry from Claude Desktop above for local read-only use; do not paste credentials into agent prompts. Restart/reload and test wallet.
4. Earlier automatic config merge failed on null configuration; manual setup not yet verified.

## Antigravity — online/remote workspace

1. Open MCP settings in the actual remote workspace.
2. Add a remote Streamable HTTP server with the same URL and OAuth if supported. Candidate raw entry for clients using `serverUrl`:

```json
{
  "mcpServers": {
    "delhivery-one": {
      "serverUrl": "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp"
    }
  }
}
```

3. Complete OAuth, reload tools and test wallet. This configuration key and remote OAuth support are version-dependent and not live verified. If unsupported, do not disable gateway authentication; use verified ChatGPT/Claude remote instead.

Local Antigravity can also use this remote route if supported. No need to clone source just to use MCP.

## All 22 commands and example prompts

These are natural-language examples, not shell commands. Supply real identifiers only when needed. Client namespaces may differ.

| # | Tool | Example prompt | Access |
| --- | --- | --- | --- |
| 1 | `get-wallet-details` | Show my current wallet balance and activation status. | Read/calculation |
| 2 | `list-client-mappings` | List my active Delhivery services. | Read/calculation |
| 3 | `lrn-shipment-search` | Find B2B shipment by LRN [LRN]. | Read/calculation |
| 4 | `get-shipment-details-by-awb` | Show shipment details for [AWB]. | Read/calculation |
| 5 | `get-awb-transit-history` | Show tracking timeline for [AWB]. | Read/calculation |
| 6 | `list-channels` | List my sales channels. | Read/calculation |
| 7 | `list-exceptions` | Show shipment exceptions. | Read/calculation |
| 8 | `list-starfleet-orders` | List my Starfleet orders. | Read/calculation |
| 9 | `bulk-rate-calculator` | Calculate rates for these origin/destination PIN codes, weights and dimensions. | Read/calculation |
| 10 | `list-pickup-requests` | List my pickup requests. | Read/calculation |
| 11 | `get-pickup-request-details` | Show pickup request [ID]. | Read/calculation |
| 12 | `list-pickup-locations` | List my pickup locations. | Read/calculation |
| 13 | `shipment-search` | Find shipments for [date range/status]. | Read/calculation |
| 14 | `get-sale-order` | Show sale order [ID]. | Read/calculation |
| 15 | `list-sale-orders-es` | List sale orders for [date range]. | Read/calculation |
| 16 | `list-client-tickets` | List my support tickets. | Read/calculation |
| 17 | `get-ticket-details` | Show support ticket [ID]. | Read/calculation |
| 18 | `create-sale-order-b2c` | Prepare a B2C order using my supplied details; stop for approval. | Owner approval + write scope |
| 19 | `manifest-order-b2c` | Prepare manifest for [order ID]; stop for approval. | Owner approval + write scope |
| 20 | `edit-pickup-add-awbs` | Prepare adding [AWBs] to pickup [ID]; stop for approval. | Owner approval + write scope |
| 21 | `create-pickup-request` | Prepare pickup at [location/date]; stop for approval. | Owner approval + write scope |
| 22 | `update-exceptions` | Prepare exception update for [AWB/action]; stop for approval. | Owner approval + write scope |

## Owner approval and safety

1. Ask AI to prepare exact operation and show arguments; do not invent missing data.
2. Write-capable OAuth grant (`mcp:write`) required. Existing `mcp:read` grants cannot silently gain write rights. If client cannot request write scope, stop.
3. Follow gateway-generated `/approve-mutation` link, authenticate privately, review exact arguments and approve or deny.
4. Client resumes exact approved operation with gateway approval metadata; never fabricate token. Five-minute confirmation token lifetime, D1 replay and duplicate safeguards. If expired, request fresh approval; if ambiguous upstream result, inspect actual shipment/order status before retrying.
5. Never test real mutations merely to check connection. Basic required/type validation only, full JSON Schema and Worker-native OAuth/gateway tests remain outstanding. No live write execution confirmed.

## Verification and troubleshooting

Ask: `List available tools and scopes, then retrieve wallet balance. Do not create or modify shipments.` Expect up to 22, depending on grant and client discovery; 17 read-only may be normal. Refresh/reconnect if cached; do not revoke working access unnecessarily. A browser GET to `/mcp` is not a valid tool test. Check `/health`, OAuth and actual wallet call. Never expose secrets in GitHub, Notion, screenshots or chat; rotate previously exposed credentials. Repository was observed public; consider making private. Local `npm.ps1` policy issue: use `npm.cmd`; no global execution policy changes. Rollback via known prior Worker deployment, not deleting D1/KV. Rollback does not undo shipments.

## Sources

Repository: https://github.com/divyasomaiya/t-traxx-delhivery-mcp/tree/v1.3-full-tools ; `docs/handoff/TOOL_INVENTORY.md`, `PLATFORM_COMPATIBILITY.md`, `SECURITY.md`, and Notion master implementation log (`https://app.notion.com/43c8373bc0118105b67de97930e93e97`). Platform steps reflect project experience and candidate configurations, not universal verified compatibility.
