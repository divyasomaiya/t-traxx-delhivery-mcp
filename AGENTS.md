# AGENTS.md — Repository Guide for AI Agents

## Guardrails

- **Never** commit secrets, API keys, tokens, or `.dev.vars` / `.env` files.
- **Never** touch the personal Cloudflare account or modify `t-traxx.com` DNS/nameservers.
- **Never** activate paid Cloudflare services (Durable Objects, R2, paid KV, etc.). Target cost is ₹0/month.
- **Never** weaken `src/tool-policy.ts`. V1.0 is strictly read-only. Denylist must always be evaluated before allowlist.
- **Always** run `npm test` after making changes to `src/` or `tests/`.

## Architecture

- `src/index.ts` — Worker `fetch` entry point, routing (`/health`, `/mcp`), JSON-RPC dispatch, security headers.
- `src/config.ts` — Environment validation, HTTPS enforcement, `buildTokenUrl()` matching `d1-mcp-mint==1.0.7`.
- `src/auth.ts` — Constant-time `GATEWAY_API_KEY` verification (`Authorization: Bearer` or `X-API-Key`).
- `src/token-manager.ts` — OAuth2 `client_credentials` minting, in-memory caching, 30s pre-expiry refresh, 3 retries.
- `src/tool-policy.ts` — Denylist-first, allowlist-enforced read-only tool filter.
- `src/upstream-client.ts` — DelhiveryOne MCP JSON-RPC client with SSE/JSON parsing, 5-min tool cache, 5 MB guard.
- `tests/gateway.test.ts` — Node built-in test suite (`node --test`).
