/**
 * Strict read-only tool policy for T-TRAXX Logistics MCP V1.0.
 *
 * Only verified read-only operations are permitted:
 * - wallet balance / wallet info (read-only)
 * - shipment tracking / shipment listing / shipment status (read-only)
 * - pickup status / pickup list (read-only)
 * - support ticket retrieval / listing (read-only)
 * - dashboard / summary (read-only)
 *
 * Explicitly blocked:
 * - shipment cancellation
 * - booking / shipment creation / manifest creation
 * - NDR mutations / reattempts / RTO actions
 * - financial transactions / recharge / debit / credit / refunds / payments
 * - pickup creation / modification / cancellation
 * - ticket creation / updates / closing / replies
 */

const BLOCKED_NAME_PATTERNS: RegExp[] = [
  /\bcancel\b/i,
  /\bcancel_/i,
  /_cancel\b/i,
  /\bbook\b/i,
  /\bbooking_create\b/i,
  /\bcreate\b/i,
  /\bmanifest\b/i,
  /\bupdate\b/i,
  /\bedit\b/i,
  /\bdelete\b/i,
  /\bremove\b/i,
  /\bmodify\b/i,
  /\bndr\b/i,
  /\breattempt\b/i,
  /\brto\b/i,
  /\brefund\b/i,
  /\brecharge\b/i,
  /\bpay\b/i,
  /\bpayment\b/i,
  /\bdebit\b/i,
  /\bcredit\b/i,
  /\bcharge\b/i,
  /\btransfer\b/i,
  /\bwithdraw\b/i,
  /\bdeposit\b/i,
  /\bsettlement\b/i,
  /\bgenerate\b/i,
  /\bschedule\b/i,
  /\braise\b/i,
  /\bclose\b/i,
  /\breopen\b/i,
  /\breply\b/i,
  /\bsubmit\b/i,
  /\bmutate\b/i,
  /\bwrite\b/i,
  /\bdispatch\b/i,
  /\bassign\b/i,
];

const ALLOWED_NAME_PATTERNS: RegExp[] = [
  // Wallet balance (read-only)
  /wallet.*(balance|info|status|details|summary|get|fetch|view)/i,
  /(get|fetch|list|check|view).*wallet/i,
  // Shipment tracking / status (read-only)
  /(track|tracking|shipment|waybill|awb).*(status|details|info|history|list|get|fetch|view)/i,
  /(get|fetch|list|track|check|view|search|find).*(shipment|waybill|awb|order)/i,
  /^track(_|$)/i,
  // Pickup status (read-only)
  /pickup.*(status|details|info|list|get|fetch|view)/i,
  /(get|fetch|list|check|view).*pickup/i,
  // Support tickets (read-only)
  /ticket.*(status|details|info|list|get|fetch|view)/i,
  /(get|fetch|list|check|view).*ticket/i,
  // Dashboard / read-only summary
  /(get|fetch|view).*dashboard/i,
  /^dashboard(_|$)/i,
];

export interface ToolPolicyResult {
  allowed: boolean;
  reason?: string;
}

/**
 * Evaluate whether an upstream MCP tool name is permitted under the V1.0
 * read-only policy. Denylist is always checked BEFORE allowlist.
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

  for (const pattern of ALLOWED_NAME_PATTERNS) {
    if (pattern.test(normalized)) {
      return { allowed: true };
    }
  }

  return {
    allowed: false,
    reason: `Tool "${toolName}" is not in the V1.0 verified read-only allowlist`,
  };
}
