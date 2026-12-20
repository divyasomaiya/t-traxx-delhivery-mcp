# T-TRAXX DelhiveryOne MCP Gateway (`t-traxx-delhivery-mcp`)

Secure, read-only Cloudflare Worker HTTPS MCP gateway implementing the verified `d1-mcp-mint==1.0.7` upstream protocol for DelhiveryOne.

## Target Infrastructure

- **Cloudflare Account ID**: `28748f971cad5e6d18e79dc53a2298e9`
- **Workers Subdomain**: `chhedadivya19.workers.dev`
- **Worker Name**: `t-traxx-delhivery-mcp`
- **Target Cost**: ₹0/month (Workers Free tier, zero paid bindings, no Durable Objects, no KV)
- **DNS Policy**: Does not modify `t-traxx.com` DNS or nameservers.

## Verified Upstream Protocol (`d1-mcp-mint==1.0.7`)

- **Auth URL**: `{D1_AUTH_URL}/realms/{D1_REALM}/protocol/openid-connect/token` (`client_credentials`, `application/x-www-form-urlencoded`)
- **Token Caching**: In-memory per isolate, refreshes 30 seconds before expiry, 3 retry attempts with exponential backoff + jitter
- **MCP Gateway**: `POST {D1_MCP_URL}` with `Authorization: Bearer <token>`, `x-hq-client-id`, `X-UCP-User-Email`, `X-UCP-Realm`, `X-Request-ID`, `Accept: application/json, text/event-stream`
- **Response Parsing**: SSE (`data: {...}`) with plain JSON fallback, 5 MB response size guard
- **Tools Cache**: 300 seconds (5 minutes)

## Endpoints

- `GET /health` — Lightweight status check (never exposes secret values).
- `POST /mcp` — Authenticated JSON-RPC 2.0 MCP endpoint (`initialize`, `ping`, `notifications/initialized`, `tools/list`, `tools/call`).

## Required Cloudflare Secrets

Set each secret via Wrangler (never commit values):

```bash
npx wrangler secret put D1_CLIENT_ID
npx wrangler secret put D1_CLIENT_SECRET
npx wrangler secret put D1_REALM
npx wrangler secret put D1_CLIENT_CMS
npx wrangler secret put GATEWAY_API_KEY
```

## Development & Verification

```bash
npm test
npm run dev
npm run deploy
```

## Read-Only Scope (V1.0)

Allowed: wallet balance, shipment tracking, pickup status, support ticket retrieval, dashboard summary.

Blocked: shipment cancellation, booking/creation, manifest creation, NDR mutations, RTO actions, financial transactions/recharges/refunds, pickup scheduling, ticket mutations.
