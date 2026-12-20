# Security Architecture — T-TRAXX Delhivery MCP V1.3

Date: 2026-12-21 IST

## Preserved V1.2 Controls

1. **OAuth 2.1 Gateway:** `@cloudflare/workers-oauth-provider` with `/authorize`, `/token`, `/register`, `allowImplicitFlow: false`, and `resourceMetadata` pointing to `https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp`.
2. **Owner Approval Passphrase:** Constant-time comparison against `OWNER_APPROVAL_KEY` via `constantTimeEqual()`.
3. **Native `globalThis.fetch` Wrapper:** Preserved in both `src/token-manager.ts` and `src/upstream-client.ts` as `(input, init) => globalThis.fetch(input, init)` to prevent Cloudflare Workers `Illegal invocation` errors.
4. **Denylist-First Read-Only Policy:** `evaluateToolPolicy()` in `src/tool-policy.ts` still checks `BLOCKED_NAME_PATTERNS` before `VERIFIED_READ_ONLY_TOOLS` and always returns `{ allowed: false }` for mutations.
5. **Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
6. **Zero Secret Logging:** Structured logs never print `D1_CLIENT_SECRET`, `OWNER_APPROVAL_KEY`, raw access tokens, or full authorization codes.

## New V1.3 Mutation Guard (`src/mutation-guard.ts`)

All 5 operational mutation tools (`create-sale-order-b2c`, `manifest-order-b2c`, `edit-pickup-add-awbs`, `create-pickup-request`, `update-exceptions`) are blocked unless a valid `_owner_confirmation` token is supplied:

- **Exact Operation & Argument Binding:** HMAC-SHA256 signature computed over `<toolName>|<sha256(toolName:canonicalJson(args))>|<nonce>|<expiresAtMs>` using `OWNER_APPROVAL_KEY` (or `OAUTH_SIGNING_SECRET`).
- **Expiration:** Default 5-minute TTL (`DEFAULT_CONFIRMATION_TTL_MS = 300_000`).
- **Replay Protection:** Single-use `nonce` tracking blocks reuse of the same token.
- **Duplicate Prevention:** Argument digest deduplication window (`DEFAULT_DEDUP_WINDOW_MS = 600_000`) blocks identical repeated mutations within 10 minutes.
- **Argument Stripping:** `_owner_confirmation` is stripped before calling upstream DelhiveryOne.
- **Structured Audit Logging:** Emits `mutation_confirmation_required`, `mutation_confirmation_denied`, `mutation_expired`, `mutation_replayed`, `mutation_duplicate_blocked`, `mutation_confirmation_accepted`, and `mutation_executed`.

## Note on Isolate Scope

Replay and deduplication maps are currently in-memory per Worker isolate (₹0 incremental cost, no paid services). For multi-isolate strict persistence in a future phase, `OAUTH_STATE` (D1 free tier) can back `consumedNonces` and `executedFingerprints`.
