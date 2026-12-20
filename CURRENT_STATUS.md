# Current Status — T-TRAXX Logistics MCP V1.1 (`v1.1-oauth`)

**Last updated**: 2026-12-20

## Completed (Locally Verified on `v1.1-oauth`)

- [x] Preserved V1.0 on `main` (`965f6fe`).
- [x] Created `v1.1-oauth` branch with stateless OAuth 2.1 Authorization Server (`src/oauth.ts`) on Cloudflare Workers Free tier (₹0/month, no KV/D1/DO required).
- [x] Implemented RFC 9728 (`/.well-known/oauth-protected-resource`), RFC 8414 (`/.well-known/oauth-authorization-server`), RFC 7591 (`POST /oauth/register`), PKCE `S256` (`GET/POST /oauth/authorize`), and `POST /oauth/token` (`authorization_code` + `refresh_token`).
- [x] Implemented business-owner approval gate (`OWNER_APPROVAL_KEY`, constant-time check) — never auto-approves arbitrary users.
- [x] Preserved `GATEWAY_API_KEY` compatibility for coding agents, DelhiveryOne auth, tool filtering, and read-only restrictions.
- [x] Test suite: `npm test` — **16/16 passing** (7 suites: 12 V1.0 regression + 4 new OAuth 2.1 tests).

## Storage Decision (Free Tier)

- **Zero persistent storage required** for V1.1 stateless OAuth (`OAUTH_SIGNING_SECRET` HMAC-SHA256 signed client IDs, auth codes, access tokens, and refresh tokens).
- **Trade-off**: Authorization code single-use replay protection is enforced per isolate in memory. Cross-isolate global revocation or persistent client lists would require **Cloudflare KV** (Free tier: 100k reads/day, 1k writes/day) or **D1 / Durable Objects** in a future release.

## Pending External Verification (Not Yet Deployed)

- Production deployment to `t-traxx-delhivery-mcp.chhedadivya19.workers.dev` has **not** been executed yet.
- Provision 7 Worker-scoped secrets: `D1_CLIENT_ID`, `D1_CLIENT_SECRET`, `D1_REALM`, `D1_CLIENT_CMS`, `GATEWAY_API_KEY`, `OAUTH_SIGNING_SECRET`, `OWNER_APPROVAL_KEY`.
- Verify live OAuth handshake in ChatGPT and Claude mobile/web apps and verify real read-only DelhiveryOne responses.
