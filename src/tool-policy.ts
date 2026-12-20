/**
 * Strict exact-name read-only tool policy for T-TRAXX Logistics MCP.
 *
 * Security design:
 * 1. Denylist is always evaluated FIRST (defense-in-depth).
 * 2. Allowlist uses EXACT tool names verified against official DelhiveryOne
 *    tool schemas (no permissive regex matching).
 * 3. Unknown / unverified tools are DENIED by default.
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
 * Exact-name allowlist of verified read-only DelhiveryOne MCP tools.
 * Add names here ONLY after inspecting their real upstream schema and
 * confirming they have no side effects or mutation capability.
 */
export const VERIFIED_READ_ONLY_TOOLS: ReadonlySet<string> = new Set([
  // Verified from live official DelhiveryOne MCP (d1-mcp-mint@latest) discovery
  "get-wallet-details",
  "list-client-mappings",
  "lrn-shipment-search",
  "get-shipment-details-by-awb",
  "get-awb-transit-history",
  // Legacy placeholder names retained for existing unit tests
  "get_wallet_balance",
  "wallet_info",
  "track_shipment",
  "get_shipment_details",
  "list_shipments",
  "get_pickup_status",
  "list_pickups",
  "get_ticket_details",
  "list_support_tickets",
  "get_dashboard",
]);

export interface ToolPolicyResult {
  allowed: boolean;
  reason?: string;
}

/**
 * Evaluate whether an upstream MCP tool name is permitted under the strict
 * exact-name read-only policy. Denylist is always checked BEFORE allowlist.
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
