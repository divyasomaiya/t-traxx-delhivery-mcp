/**
 * Official 22-tool policy for T-TRAXX Logistics MCP V1.3.
 *
 * Security design:
 * 1. Denylist is always evaluated FIRST for strict read-only evaluation (`evaluateToolPolicy`).
 * 2. Read-only / calculation allowlist contains the 17 verified DelhiveryOne tools:
 *    - Original 5 from V1.2
 *    - 12 additional read/calculation candidates verified from live upstream logs
 * 3. Operational mutation allowlist contains the 5 verified DelhiveryOne mutation tools,
 *    which are strictly gated behind explicit owner confirmation, expiration, replay
 *    protection, duplicate prevention, and audit logging in `src/mutation-guard.ts`.
 * 4. All unknown tools and non-listed patterns are DENIED by default.
 */

const BLOCKED_NAME_PATTERNS: RegExp[] = [
  /cancel/i,
  /book/i,
  /create/i,
  /manifest/i,
  /update/i,
  /edit/i,
  /delete/i,
  /remove/i,
  /modify/i,
  /ndr/i,
  /reattempt/i,
  /rto/i,
  /refund/i,
  /recharge/i,
  /\bpay\b/i,
  /payment/i,
  /debit/i,
  /credit/i,
  /charge/i,
  /transfer/i,
  /withdraw/i,
  /deposit/i,
  /settlement/i,
  /generate/i,
  /schedule/i,
  /raise/i,
  /close/i,
  /reopen/i,
  /reply/i,
  /submit/i,
  /mutate/i,
  /write/i,
  /dispatch/i,
  /assign/i,
];

/**
 * Original 5 read-only tools retained from V1.2.
 */
export const CORE_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  "get-wallet-details",
  "list-client-mappings",
  "lrn-shipment-search",
  "get-shipment-details-by-awb",
  "get-awb-transit-history",
]);

/**
 * Additional 12 read/calculation candidates verified from live upstream logs.
 */
export const EXPANDED_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  "list-channels",
  "list-exceptions",
  "list-starfleet-orders",
  "bulk-rate-calculator",
  "list-pickup-requests",
  "get-pickup-request-details",
  "list-pickup-locations",
  "shipment-search",
  "get-sale-order",
  "list-sale-orders-es",
  "list-client-tickets",
  "get-ticket-details",
]);

/**
 * Exact-name allowlist of all 17 verified read-only / calculation DelhiveryOne MCP tools.
 */
export const VERIFIED_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  ...CORE_READ_ONLY_TOOLS,
  ...EXPANDED_READ_ONLY_TOOLS,
]);

/**
 * Exact-name allowlist of the 5 official operational (mutation) DelhiveryOne MCP tools.
 * Never permitted without explicit owner confirmation via `src/mutation-guard.ts`.
 */
export const OFFICIAL_MUTATION_TOOLS: ReadonlySet<string> = new Set([
  "create-sale-order-b2c",
  "manifest-order-b2c",
  "edit-pickup-add-awbs",
  "create-pickup-request",
  "update-exceptions",
]);

/**
 * All 22 official DelhiveryOne MCP tools verified from live upstream Cloudflare logs.
 */
export const ALL_OFFICIAL_TOOLS: ReadonlySet<string> = new Set([
  ...VERIFIED_READ_ONLY_TOOLS,
  ...OFFICIAL_MUTATION_TOOLS,
]);

export interface ToolPolicyResult {
  allowed: boolean;
  reason?: string;
}

export type ToolClassification = "read_only" | "mutation" | "blocked" | "unknown";

export interface ToolClassificationResult {
  classification: ToolClassification;
  allowed: boolean;
  requiresConfirmation: boolean;
  reason?: string;
}

/**
 * Strict read-only policy check. Denylist is always checked BEFORE allowlist.
 * Mutation tools always return `{ allowed: false }` here.
 */
export function evaluateToolPolicy(toolName: string): ToolPolicyResult {
  const normalized = toolName.trim().toLowerCase();

  if (!normalized) {
    return { allowed: false, reason: "Empty tool name is not permitted" };
  }

  for (const pattern of BLOCKED_NAME_PATTERNS) {
    if (pattern.test(normalized)) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" is blocked by read-only policy (mutation/restricted operation)`,
      };
    }
  }

  if (VERIFIED_READ_ONLY_TOOLS.has(normalized)) {
    return { allowed: true };
  }

  return {
    allowed: false,
    reason: `Tool "${toolName}" is not in the verified exact-name read-only allowlist`,
  };
}

/**
 * Classify any tool name for V1.3 full official tool routing.
 * - `read_only`: permitted directly (passes denylist + allowlist)
 * - `mutation`: permitted ONLY after passing `verifyAndConsumeConfirmation`
 * - `blocked`: denied outright by denylist
 * - `unknown`: denied outright (not in the official 22-tool set)
 */
export function classifyTool(toolName: string): ToolClassificationResult {
  const normalized = toolName.trim().toLowerCase();

  if (!normalized) {
    return {
      classification: "blocked",
      allowed: false,
      requiresConfirmation: false,
      reason: "Empty tool name is not permitted",
    };
  }

  if (OFFICIAL_MUTATION_TOOLS.has(normalized)) {
    return {
      classification: "mutation",
      allowed: false,
      requiresConfirmation: true,
      reason: `Tool "${toolName}" is an operational mutation tool and requires explicit owner confirmation`,
    };
  }

  const ro = evaluateToolPolicy(normalized);
  if (ro.allowed) {
    return {
      classification: "read_only",
      allowed: true,
      requiresConfirmation: false,
    };
  }

  const isPatternBlocked = BLOCKED_NAME_PATTERNS.some((p) => p.test(normalized));
  return {
    classification: isPatternBlocked ? "blocked" : "unknown",
    allowed: false,
    requiresConfirmation: false,
    reason: ro.reason,
  };
}
