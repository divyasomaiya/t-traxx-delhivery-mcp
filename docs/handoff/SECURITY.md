# Security Architecture — T-TRAXX Delhivery MCP V1.3 (Production Readiness)

Date: 2026-12-21 IST

## Owner Approval Workflow (`/approve-mutation`)

1. AI client calls one of the 5 guarded operational tools with upstream arguments.
2. Gateway validates OAuth scope (`mcp:write` required; existing `mcp:read`-only grants are denied), validates required upstream arguments against `inputSchema.required`, creates a persistent `pending` approval row in D1 (`mutation_approvals`), and returns an `approval_id` + browser link (`/approve-mutation?id=...`).
3. **The owner passphrase is NEVER requested in AI chat.**
4. Owner opens `/approve-mutation?id=...` in a browser, inspects the exact `tool_name`, canonical JSON arguments, SHA-256 `args_digest`, and expiration timestamp, and submits `OWNER_APPROVAL_KEY` to **Approve Exact Operation** or **Deny**.
5. AI client retries the tool call with the same arguments + `_approval_id` (or `_owner_confirmation`).
6. Gateway atomically consumes the single-use `nonce` (`mutation_nonces` via `INSERT OR IGNORE`), atomically claims the `args_digest` dedup slot (`mutation_dedup`), strips internal confirmation keys (`_approval_id`, `_owner_confirmation`), executes the upstream mutation **once** (no blind retries), and records `completed` or `failed_ambiguous`.

## Required D1 Migration

Before deploying V1.3 to production, apply:
```bash
npx wrangler d1 execute t-traxx-oauth-state --remote --file=migrations/0002_mutation_approvals.sql
```
Tables created: `mutation_approvals`, `mutation_nonces`, `mutation_dedup`.

## OAuth Scopes

- `mcp:read` — 17 read/calculation tools (default for existing grants; cannot invoke mutations).
- `mcp:write` — Enables requesting owner approval for the 5 guarded operational tools (still requires separate per-operation browser approval).

## Preserved V1.2 Controls

- `@cloudflare/workers-oauth-provider` OAuth 2.1 + PKCE (`allowImplicitFlow: false`).
- Native `(input, init) => globalThis.fetch(input, init)` wrappers in `token-manager.ts` and `upstream-client.ts`.
- Constant-time `OWNER_APPROVAL_KEY` verification and security headers.
- Denylist-first `evaluateToolPolicy()` for strict read-only checks.
- ₹0/month free-tier architecture (no paid services).
