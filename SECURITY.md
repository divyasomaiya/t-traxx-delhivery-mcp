# Security Policy — `t-traxx-delhivery-mcp`

## Secret Management

- All confidential values (`D1_CLIENT_ID`, `D1_CLIENT_SECRET`, `D1_REALM`, `D1_CLIENT_CMS`, `GATEWAY_API_KEY`) must be stored exclusively as **Cloudflare Secrets**.
- Never commit secrets to git, paste them into Notion, or log them.
- `.gitignore` excludes `.dev.vars*`, `.env*`, and `.wrangler/`.

## Authentication & Transport Security

- **HTTPS-only**: `loadConfig()` and `TokenManager` reject any non-`https://` upstream URL.
- **Client Auth**: `/mcp` requires a valid `GATEWAY_API_KEY` via `Authorization: Bearer <key>` or `X-API-Key: <key>`, verified with constant-time comparison (`constantTimeEqual`).
- **Response Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

## Read-Only Enforcement

- `evaluateToolPolicy()` checks the mutation/restricted **denylist first**, then the verified read-only **allowlist**.
- Enforced on both `tools/list` (hides blocked tools) and `tools/call` (returns HTTP `403`, JSON-RPC `-32003`).
- Unknown tools are denied by default.

## Error Sanitization

- Upstream HTTP errors, token mint failures, and unexpected exceptions return sanitized messages containing only a correlation `request_id` and HTTP status code — never raw secrets, access tokens, or upstream stack traces.
