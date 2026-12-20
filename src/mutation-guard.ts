import { constantTimeEqual } from "./auth.ts";
import type { D1DatabaseLike, Env } from "./types.ts";

/** Default confirmation token & approval request TTL: 5 minutes. */
export const DEFAULT_CONFIRMATION_TTL_MS = 5 * 60 * 1000;

/** Duplicate mutation prevention window: 10 minutes. */
export const DEFAULT_DEDUP_WINDOW_MS = 10 * 60 * 1000;

/** Argument key carrying the owner confirmation token (stripped before upstream call). */
export const CONFIRMATION_ARG_KEY = "_owner_confirmation";

/** Argument key carrying an approval request ID (stripped before upstream call). */
export const APPROVAL_ID_ARG_KEY = "_approval_id";

export type ApprovalStatus =
  | "pending"
  | "approved"
  | "denied"
  | "expired"
  | "executing"
  | "completed"
  | "failed_ambiguous";

export interface ApprovalRequestRecord {
  id: string;
  tool_name: string;
  args_json: string;
  args_digest: string;
  status: ApprovalStatus;
  confirmation_token: string | null;
  nonce: string | null;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  executed_at: number | null;
  request_id: string;
}

export interface ConfirmationTokenInfo {
  confirmationToken: string;
  nonce: string;
  expiresAtMs: number;
  argsDigest: string;
}

export interface ConfirmationCheckResult {
  valid: boolean;
  reason?: string;
  argsDigest?: string;
  nonce?: string;
  approvalId?: string;
}

/** Fallback in-memory stores used ONLY when `env.OAUTH_STATE` D1 is unbound (e.g. unit tests). */
const memApprovals = new Map<string, ApprovalRequestRecord>();
const memNonces = new Map<string, number>();
const memDedup = new Map<string, { status: string; expiresAt: number }>();

export function resetMutationGuardState(): void {
  memApprovals.clear();
  memNonces.clear();
  memDedup.clear();
}

export function canonicalizeArgs(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeArgs).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => k !== CONFIRMATION_ARG_KEY && k !== APPROVAL_ID_ARG_KEY && record[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeArgs(record[k])}`).join(",")}}`;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getSigningSecret(env: Env): string {
  return (env.OWNER_APPROVAL_KEY ?? env.OAUTH_SIGNING_SECRET ?? "").trim();
}

export async function computeArgsDigest(
  toolName: string,
  args: Record<string, unknown>
): Promise<string> {
  return sha256Hex(`${toolName.trim().toLowerCase()}:${canonicalizeArgs(args)}`);
}

export function stripConfirmationArgs(args: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k !== CONFIRMATION_ARG_KEY && k !== APPROVAL_ID_ARG_KEY) {
      clean[k] = v;
    }
  }
  return clean;
}

/** Backwards-compatible alias. */
export const stripConfirmationArg = stripConfirmationArgs;

/**
 * Validate that mutation arguments are a non-null JSON object before approval
 * or execution. When an upstream `inputSchema` with `required` keys is available,
 * enforce that all required keys are present.
 */
export function validateMutationArgs(
  toolName: string,
  args: Record<string, unknown>,
  inputSchema?: Record<string, unknown>
): { valid: boolean; reason?: string } {
  const clean = stripConfirmationArgs(args);
  if (!clean || typeof clean !== "object" || Array.isArray(clean)) {
    return { valid: false, reason: `Invalid arguments for "${toolName}": expected JSON object` };
  }
  const required = inputSchema?.required;
  if (Array.isArray(required)) {
    const missing = required.filter(
      (key): key is string => typeof key === "string" && !(key in clean)
    );
    if (missing.length > 0) {
      return {
        valid: false,
        reason: `Missing required upstream arguments for "${toolName}": ${missing.join(", ")}`,
      };
    }
  }
  const props = inputSchema?.properties;
  if (props && typeof props === "object") {
    for (const [key, schemaVal] of Object.entries(props as Record<string, unknown>)) {
      if (!(key in clean) || clean[key] === undefined) continue;
      if (!schemaVal || typeof schemaVal !== "object") continue;
      const expectedType = (schemaVal as Record<string, unknown>).type;
      const val = clean[key];
      if (expectedType === "string" && typeof val !== "string") {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be a string` };
      }
      if (expectedType === "boolean" && typeof val !== "boolean") {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be a boolean` };
      }
      if (expectedType === "number" && (typeof val !== "number" || !Number.isFinite(val))) {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be a number` };
      }
      if (expectedType === "integer" && (typeof val !== "number" || !Number.isInteger(val))) {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be an integer` };
      }
      if (expectedType === "array" && !Array.isArray(val)) {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be an array` };
      }
      if (expectedType === "object" && (typeof val !== "object" || val === null || Array.isArray(val))) {
        return { valid: false, reason: `Argument "${key}" for "${toolName}" must be an object` };
      }
    }
  }
  return { valid: true };
}

export async function issueConfirmationToken(
  env: Env,
  toolName: string,
  args: Record<string, unknown>,
  nowMs: number = Date.now(),
  ttlMs: number = DEFAULT_CONFIRMATION_TTL_MS
): Promise<ConfirmationTokenInfo> {
  const secret = getSigningSecret(env);
  if (!secret) {
    throw new Error("OWNER_APPROVAL_KEY is not configured; mutation confirmations cannot be issued");
  }
  const normalizedTool = toolName.trim().toLowerCase();
  const cleanArgs = stripConfirmationArgs(args);
  const argsDigest = await computeArgsDigest(normalizedTool, cleanArgs);
  const nonce = crypto.randomUUID();
  const expiresAtMs = nowMs + ttlMs;
  const message = `${normalizedTool}|${argsDigest}|${nonce}|${expiresAtMs}`;
  const signature = await hmacSha256Hex(secret, message);
  return {
    confirmationToken: `${nonce}.${expiresAtMs}.${signature}`,
    nonce,
    expiresAtMs,
    argsDigest,
  };
}

/**
 * Create a persistent `pending` owner approval request for a mutation call.
 * The AI client receives only the `approval_id` and owner approval URL — never
 * the owner passphrase.
 */
export async function createApprovalRequest(
  env: Env,
  toolName: string,
  args: Record<string, unknown>,
  requestId: string,
  baseUrl: string,
  nowMs: number = Date.now(),
  ttlMs: number = DEFAULT_CONFIRMATION_TTL_MS
): Promise<{ approvalId: string; approvalUrl: string; argsDigest: string; expiresAtMs: number }> {
  const normalizedTool = toolName.trim().toLowerCase();
  const cleanArgs = stripConfirmationArgs(args);
  const argsJson = canonicalizeArgs(cleanArgs);
  const argsDigest = await sha256Hex(`${normalizedTool}:${argsJson}`);
  const approvalId = crypto.randomUUID();
  const expiresAtMs = nowMs + ttlMs;

  const record: ApprovalRequestRecord = {
    id: approvalId,
    tool_name: normalizedTool,
    args_json: argsJson,
    args_digest: argsDigest,
    status: "pending",
    confirmation_token: null,
    nonce: null,
    created_at: nowMs,
    expires_at: expiresAtMs,
    decided_at: null,
    executed_at: null,
    request_id: requestId,
  };

  if (env.OAUTH_STATE) {
    await env.OAUTH_STATE.prepare(
      `INSERT INTO mutation_approvals
        (id, tool_name, args_json, args_digest, status, confirmation_token, nonce, created_at, expires_at, decided_at, executed_at, request_id)
       VALUES (?, ?, ?, ?, 'pending', NULL, NULL, ?, ?, NULL, NULL, ?)`
    )
      .bind(approvalId, normalizedTool, argsJson, argsDigest, nowMs, expiresAtMs, requestId)
      .run();
  } else {
    memApprovals.set(approvalId, record);
  }

  console.log(
    JSON.stringify({
      event: "mutation_approval_created",
      request_id: requestId,
      approval_id: approvalId,
      tool: normalizedTool,
      args_digest: argsDigest,
      expires_at: expiresAtMs,
    })
  );

  const cleanBase = baseUrl.replace(/\/+$/, "");
  return {
    approvalId,
    approvalUrl: `${cleanBase}/approve-mutation?id=${encodeURIComponent(approvalId)}`,
    argsDigest,
    expiresAtMs,
  };
}

export async function getApprovalRequest(
  env: Env,
  approvalId: string
): Promise<ApprovalRequestRecord | null> {
  if (env.OAUTH_STATE?.prepare) {
    const stmt = env.OAUTH_STATE.prepare(
      `SELECT id, tool_name, args_json, args_digest, status, confirmation_token, nonce, created_at, expires_at, decided_at, executed_at, request_id
       FROM mutation_approvals WHERE id = ?`
    ).bind(approvalId);
    if (typeof stmt.first === "function") {
      return stmt.first<ApprovalRequestRecord>();
    }
  }
  return memApprovals.get(approvalId) ?? null;
}

/**
 * Owner approves a pending mutation request directly in the browser UI.
 * Authenticates the owner via `OWNER_APPROVAL_KEY` (never shared in AI chat).
 */
export async function approveMutationRequest(
  env: Env,
  approvalId: string,
  providedOwnerKey: string,
  nowMs: number = Date.now()
): Promise<{ ok: boolean; status: number; message: string; record?: ApprovalRequestRecord }> {
  const ownerKey = (env.OWNER_APPROVAL_KEY ?? "").trim();
  if (!ownerKey || !providedOwnerKey || !constantTimeEqual(providedOwnerKey, ownerKey)) {
    return { ok: false, status: 403, message: "Invalid owner approval passphrase" };
  }

  const record = await getApprovalRequest(env, approvalId);
  if (!record) {
    return { ok: false, status: 404, message: "Approval request not found" };
  }
  if (nowMs > record.expires_at) {
    if (env.OAUTH_STATE) {
      await env.OAUTH_STATE.prepare(
        `UPDATE mutation_approvals SET status = 'expired', decided_at = ? WHERE id = ? AND status = 'pending'`
      )
        .bind(nowMs, approvalId)
        .run();
    } else {
      record.status = "expired";
      record.decided_at = nowMs;
    }
    return { ok: false, status: 410, message: "Approval request has expired" };
  }
  if (record.status !== "pending") {
    return { ok: false, status: 409, message: `Approval request is already ${record.status}` };
  }

  const args = JSON.parse(record.args_json) as Record<string, unknown>;
  const issued = await issueConfirmationToken(
    env,
    record.tool_name,
    args,
    nowMs,
    Math.max(1000, record.expires_at - nowMs)
  );

  if (env.OAUTH_STATE) {
    const res = await env.OAUTH_STATE.prepare(
      `UPDATE mutation_approvals
       SET status = 'approved', confirmation_token = ?, nonce = ?, decided_at = ?
       WHERE id = ? AND status = 'pending' AND expires_at >= ?`
    )
      .bind(issued.confirmationToken, issued.nonce, nowMs, approvalId, nowMs)
      .run();
    if (!res.success || (res.meta.changes ?? 0) === 0) {
      return { ok: false, status: 409, message: "Approval request could not be updated (concurrent decision)" };
    }
  } else {
    record.status = "approved";
    record.confirmation_token = issued.confirmationToken;
    record.nonce = issued.nonce;
    record.decided_at = nowMs;
  }

  console.log(
    JSON.stringify({
      event: "mutation_approval_approved",
      approval_id: approvalId,
      tool: record.tool_name,
      nonce: issued.nonce,
      args_digest: record.args_digest,
    })
  );

  return {
    ok: true,
    status: 200,
    message: "Approved. Return to your AI client and retry the tool call with the approval_id.",
    record: { ...record, status: "approved", confirmation_token: issued.confirmationToken, nonce: issued.nonce, decided_at: nowMs },
  };
}

export async function denyMutationRequest(
  env: Env,
  approvalId: string,
  providedOwnerKey: string,
  nowMs: number = Date.now()
): Promise<{ ok: boolean; status: number; message: string }> {
  const ownerKey = (env.OWNER_APPROVAL_KEY ?? "").trim();
  if (!ownerKey || !providedOwnerKey || !constantTimeEqual(providedOwnerKey, ownerKey)) {
    return { ok: false, status: 403, message: "Invalid owner approval passphrase" };
  }
  if (env.OAUTH_STATE) {
    const res = await env.OAUTH_STATE.prepare(
      `UPDATE mutation_approvals SET status = 'denied', decided_at = ? WHERE id = ? AND status = 'pending'`
    )
      .bind(nowMs, approvalId)
      .run();
    if ((res.meta.changes ?? 0) === 0) {
      return { ok: false, status: 409, message: "Approval request is not pending" };
    }
  } else {
    const record = memApprovals.get(approvalId);
    if (!record || record.status !== "pending") {
      return { ok: false, status: 409, message: "Approval request is not pending" };
    }
    record.status = "denied";
    record.decided_at = nowMs;
  }
  console.log(JSON.stringify({ event: "mutation_approval_denied", approval_id: approvalId }));
  return { ok: true, status: 200, message: "Mutation request denied." };
}

async function atomicConsumeNonce(
  db: D1DatabaseLike | undefined,
  nonce: string,
  argsDigest: string,
  expiresAtMs: number,
  nowMs: number
): Promise<boolean> {
  if (db) {
    const res = await db
      .prepare(
        `INSERT OR IGNORE INTO mutation_nonces (nonce, args_digest, expires_at, consumed_at)
         VALUES (?, ?, ?, ?)`
      )
      .bind(nonce, argsDigest, expiresAtMs, nowMs)
      .run();
    return res.success && (res.meta.changes ?? 0) === 1;
  }
  const existing = memNonces.get(nonce);
  if (existing !== undefined && existing > nowMs) return false;
  memNonces.set(nonce, expiresAtMs);
  return true;
}

async function atomicClaimDedup(
  db: D1DatabaseLike | undefined,
  argsDigest: string,
  toolName: string,
  nowMs: number,
  dedupWindowMs: number
): Promise<boolean> {
  const expiresAt = nowMs + dedupWindowMs;
  if (db) {
    // Delete expired entries first so re-execution after the window is allowed
    await db
      .prepare(`DELETE FROM mutation_dedup WHERE args_digest = ? AND expires_at <= ?`)
      .bind(argsDigest, nowMs)
      .run();
    const res = await db
      .prepare(
        `INSERT OR IGNORE INTO mutation_dedup (args_digest, tool_name, status, expires_at, updated_at)
         VALUES (?, ?, 'executing', ?, ?)`
      )
      .bind(argsDigest, toolName, expiresAt, nowMs)
      .run();
    return res.success && (res.meta.changes ?? 0) === 1;
  }
  const existing = memDedup.get(argsDigest);
  if (existing && existing.expiresAt > nowMs) return false;
  memDedup.set(argsDigest, { status: "executing", expiresAt });
  return true;
}

export async function recordMutationOutcome(
  env: Env,
  approvalId: string | undefined,
  argsDigest: string,
  outcome: "completed" | "failed_ambiguous",
  nowMs: number = Date.now()
): Promise<void> {
  if (env.OAUTH_STATE) {
    await env.OAUTH_STATE.prepare(
      `UPDATE mutation_dedup SET status = ?, updated_at = ? WHERE args_digest = ?`
    )
      .bind(outcome, nowMs, argsDigest)
      .run();
    if (approvalId) {
      await env.OAUTH_STATE.prepare(
        `UPDATE mutation_approvals SET status = ?, executed_at = ? WHERE id = ?`
      )
        .bind(outcome, nowMs, approvalId)
        .run();
    }
  } else {
    const entry = memDedup.get(argsDigest);
    if (entry) entry.status = outcome;
    if (approvalId) {
      const rec = memApprovals.get(approvalId);
      if (rec) {
        rec.status = outcome;
        rec.executed_at = nowMs;
      }
    }
  }
}

export async function verifyAndConsumeConfirmation(
  env: Env,
  toolName: string,
  args: Record<string, unknown>,
  confirmationToken: string | undefined,
  requestId: string,
  nowMs: number = Date.now(),
  dedupWindowMs: number = DEFAULT_DEDUP_WINDOW_MS,
  approvalId?: string
): Promise<ConfirmationCheckResult> {
  const normalizedTool = toolName.trim().toLowerCase();
  const cleanArgs = stripConfirmationArgs(args);
  const argsDigest = await computeArgsDigest(normalizedTool, cleanArgs);

  let effectiveToken = confirmationToken;

  // If caller passed an approval_id (from browser approval UI), load its issued token
  if (!effectiveToken && approvalId) {
    const record = await getApprovalRequest(env, approvalId);
    if (!record) {
      return { valid: false, reason: `Approval request "${approvalId}" not found`, argsDigest, approvalId };
    }
    if (record.tool_name !== normalizedTool || record.args_digest !== argsDigest) {
      return {
        valid: false,
        reason: "Approved operation or arguments do not match this tool call",
        argsDigest,
        approvalId,
      };
    }
    if (record.status !== "approved" || !record.confirmation_token) {
      return {
        valid: false,
        reason: `Approval request "${approvalId}" is ${record.status} (not approved for execution)`,
        argsDigest,
        approvalId,
      };
    }
    effectiveToken = record.confirmation_token;
  }

  const secret = getSigningSecret(env);
  if (!secret) {
    return {
      valid: false,
      reason: "OWNER_APPROVAL_KEY is not configured; mutation tools are disabled",
      argsDigest,
    };
  }

  if (!effectiveToken || typeof effectiveToken !== "string") {
    console.log(
      JSON.stringify({
        event: "mutation_confirmation_required",
        request_id: requestId,
        tool: normalizedTool,
        args_digest: argsDigest,
      })
    );
    return {
      valid: false,
      reason: `Explicit owner confirmation required for "${toolName}" (args_digest=${argsDigest})`,
      argsDigest,
    };
  }

  const parts = effectiveToken.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "Invalid owner confirmation token format", argsDigest };
  }

  const [nonce, expiresAtStr, providedSig] = parts;
  const expiresAtMs = Number.parseInt(expiresAtStr, 10);
  if (!nonce || !Number.isFinite(expiresAtMs) || !providedSig) {
    return { valid: false, reason: "Malformed owner confirmation token", argsDigest };
  }

  if (nowMs > expiresAtMs) {
    console.log(JSON.stringify({ event: "mutation_expired", request_id: requestId, tool: normalizedTool, nonce, args_digest: argsDigest }));
    return { valid: false, reason: "Owner confirmation token has expired", argsDigest, nonce };
  }

  const message = `${normalizedTool}|${argsDigest}|${nonce}|${expiresAtMs}`;
  const expectedSig = await hmacSha256Hex(secret, message);
  if (!constantTimeEqual(providedSig, expectedSig)) {
    console.log(JSON.stringify({ event: "mutation_confirmation_denied", request_id: requestId, tool: normalizedTool, nonce, reason: "signature_mismatch", args_digest: argsDigest }));
    return {
      valid: false,
      reason: "Owner confirmation token signature does not match this exact operation and arguments",
      argsDigest,
      nonce,
    };
  }

  const nonceClaimed = await atomicConsumeNonce(env.OAUTH_STATE, nonce, argsDigest, expiresAtMs, nowMs);
  if (!nonceClaimed) {
    console.log(JSON.stringify({ event: "mutation_replayed", request_id: requestId, tool: normalizedTool, nonce, args_digest: argsDigest }));
    return {
      valid: false,
      reason: "Owner confirmation token has already been used (replay blocked)",
      argsDigest,
      nonce,
    };
  }

  const dedupClaimed = await atomicClaimDedup(env.OAUTH_STATE, argsDigest, normalizedTool, nowMs, dedupWindowMs);
  if (!dedupClaimed) {
    console.log(JSON.stringify({ event: "mutation_duplicate_blocked", request_id: requestId, tool: normalizedTool, nonce, args_digest: argsDigest }));
    return {
      valid: false,
      reason: "Duplicate mutation blocked within deduplication window",
      argsDigest,
      nonce,
    };
  }

  if (approvalId && env.OAUTH_STATE) {
    await env.OAUTH_STATE.prepare(
      `UPDATE mutation_approvals SET status = 'executing' WHERE id = ? AND status = 'approved'`
    )
      .bind(approvalId)
      .run();
  }

  console.log(JSON.stringify({ event: "mutation_confirmation_accepted", request_id: requestId, tool: normalizedTool, nonce, args_digest: argsDigest }));
  return { valid: true, argsDigest, nonce, approvalId };
}
