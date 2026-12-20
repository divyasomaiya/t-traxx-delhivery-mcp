# Changelog

## [1.1.0] - 2026-12-20 (`v1.1-oauth` branch)

### Added
- Stateless OAuth 2.1 Authorization Server (`src/oauth.ts`) compatible with Cloudflare Workers Free tier (₹0/month, zero KV/D1/DO required).
- Discovery metadata: `GET /.well-known/oauth-protected-resource` (RFC 9728) and `GET /.well-known/oauth-authorization-server` (RFC 8414).
- Dynamic Client Registration (`POST /oauth/register`, RFC 7591) with strict `redirect_uri` validation (HTTPS or `http://localhost` / `127.0.0.1` only).
- Authorization endpoint (`GET/POST /oauth/authorize`) with mandatory PKCE `S256` and constant-time business-owner approval passphrase (`OWNER_APPROVAL_KEY`).
- Token endpoint (`POST /oauth/token`) supporting `authorization_code` (with PKCE S256 & in-isolate replay protection) and `refresh_token` rotation.
- Dual auth on `POST /mcp`: accepts either `GATEWAY_API_KEY` (V1.0 coding agents) or signed OAuth access token, returning `WWW-Authenticate: Bearer resource_metadata=...` on `401`.
- Preserved `/health` `ready` semantics and added `oauth_enabled` flag.
- Added `tests/oauth.test.ts` — full suite now **16/16 passing** (7 suites).

## [1.0.0] - 2026-12-20

### Added
- Inspected official `d1-mcp-mint==1.0.7` wheel (`server.py`, `token_manager.py`, `__init__.py`, `METADATA`).
- Implemented Cloudflare Worker HTTPS MCP gateway (`t-traxx-delhivery-mcp`) targeting the free tier (₹0/month).
- Implemented `client_credentials` token manager with in-memory caching, 30s pre-expiry refresh, and 3-attempt retry/backoff.
- Implemented constant-time `GATEWAY_API_KEY` client authentication.
- Implemented strict denylist-first, allowlist-enforced read-only tool policy blocking cancellations, bookings, NDR mutations, and financial transactions.
- Added SSE + plain JSON response parsing, 5-minute tool discovery cache, 5 MB response size limit, and sanitized error handling.
- Added security & protocol test suite (`tests/gateway.test.ts`) — 12/12 passing.
- Added `wrangler.toml`, `README.md`, `AGENTS.md`, `CURRENT_STATUS.md`, `SECURITY.md`, `DEPLOYMENT.md`, `CONNECTOR_SETUP.md`, and `.gitignore`.
- Documented `GATEWAY_API_KEY` compatibility across Google Antigravity, Claude, and ChatGPT and Cloudflare Worker handover steps.
