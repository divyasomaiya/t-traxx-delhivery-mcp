# Changelog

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
