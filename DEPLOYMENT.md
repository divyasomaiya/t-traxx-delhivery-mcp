# Deployment Guide — `t-traxx-delhivery-mcp`

## Target Cloudflare Environment

- **Account**: `chhedadivya19@gmail.com`
- **Account ID**: `28748f971cad5e6d18e79dc53a2298e9`
- **Workers Subdomain**: `chhedadivya19.workers.dev`
- **Worker Name**: `t-traxx-delhivery-mcp`
- **Expected URL**: `https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev`
- **Cost Target**: ₹0/month (Workers Free tier; no Durable Objects, R2, paid KV, or custom domains)

## Guardrails

- Do **not** touch the personal Cloudflare account.
- Do **not** modify `t-traxx.com` DNS or nameservers.
- Do **not** activate paid Cloudflare services.
- Worker secrets set with `wrangler secret put` are **Worker-scoped** (scoped only to `t-traxx-delhivery-mcp`, not global across the account).

## Pre-Deployment Verification

```bash
npm test
npx wrangler whoami
```

Confirm `wrangler whoami` lists account ID `28748f971cad5e6d18e79dc53a2298e9`.

## Deploy Worker

Using the existing authenticated Cloudflare connection (no additional API token required):

```bash
npx wrangler deploy
```

## Configure Worker-Scoped Secrets

Set all 5 confidential values directly in Cloudflare Secrets (never commit or paste into Notion/logs):

```bash
npx wrangler secret put D1_CLIENT_ID
npx wrangler secret put D1_CLIENT_SECRET
npx wrangler secret put D1_REALM
npx wrangler secret put D1_CLIENT_CMS
npx wrangler secret put GATEWAY_API_KEY
npx wrangler secret put OAUTH_SIGNING_SECRET
npx wrangler secret put OWNER_APPROVAL_KEY
```

Non-secret vars already configured in `wrangler.toml`:
- `D1_AUTH_URL = "https://ucp-auth.delhivery.com/holyknight"`
- `D1_MCP_URL = "https://mcp-client.delhivery.com/mcp"`
- `D1_USER_EMAIL = "--"`

## Post-Deployment Smoke Checks

1. Health check (must return `"ready": true`, never exposes secret values):
   ```bash
   curl -sS https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/health
   ```
2. Unauthorized check (must return HTTP `401`):
   ```bash
   curl -i -X POST https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
   ```
3. Authorized `initialize` & `tools/list`:
   ```bash
   curl -sS -X POST https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp \
     -H "Authorization: Bearer <GATEWAY_API_KEY>" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
   ```
4. Verify at least one real read-only DelhiveryOne tool call (e.g. wallet balance or shipment tracking) before marking live integration complete.
