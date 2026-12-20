# Hands off — stable baseline and handover
Repository: https://github.com/divyasomaiya/t-traxx-delhivery-mcp
Branch v1.2-sdk, stable commit 2c24653. Preserve main and v1.1-oauth.
Worker: t-traxx-delhivery-mcp, dedicated account 28748f971cad5e6d18e79dc53a2298e9.
Endpoint: https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp
Health: same origin /health.
Notion: https://app.notion.com/43c8373bc0118105b67de97930e93e97
OAuth provider 1.5.0, MCP SDK 1.32.3 (reported by Antigravity).
KV OAUTH_KV: ff63a116ac1448f79e6c02a5522de896
D1 OAUTH_STATE: 2266edf3-0a24-47d1-8566-b5c365eea803
Secrets (names only): D1_CLIENT_ID, D1_CLIENT_SECRET, D1_REALM, D1_CLIENT_CMS, GATEWAY_API_KEY, OAUTH_SIGNING_SECRET, OWNER_APPROVAL_KEY.
D1_AUTH_URL=https://ucp-auth.delhivery.com/holyknight
D1_MCP_URL=https://mcp-client.delhivery.com/mcp
D1_USER_EMAIL=--
Never expose credentials. Rotate previously exposed credentials before broader production use. Keep personal Cloudflare and DNS untouched.
Local fallback: uv python install 3.12; uvx --python 3.12 d1-mcp-mint@latest with official environment configuration.
Remote: OAuth, existing owner approval key. Test wallet, tracking, then PC-off mobile.
Rollback: restore verified stable bundle and compatible bindings; do not delete KV or secrets.
GitHub write integration previously returned 403; copy documentation into repository locally and commit without changing deployed code.
