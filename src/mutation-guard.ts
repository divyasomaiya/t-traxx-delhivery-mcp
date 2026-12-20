import { constantTimeEqual } from "./auth.ts";
import type { Env } from "./types.ts";

/** Default confirmation token TTL: 5 minutes. */
export const DEFAULT_CONFIRMATION_TTL_MS = 5 * 60 * 1000;

/** Duplicate mutation prevention window: 10 minutes. */
export const DEFAULT_DEDUP_WINDOW_MS = 10 * 60 * 1000;

/** Argument key carrying the owner confirmation token (stripped before upstream call). */
export const CONFIRMATION_ARG_KEY = "_owner_confirmation";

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
}

/** In-memory replay protection & duplicate prevention state per Worker isolate. */
const consumedNonces = new Map<string, number>();
const executedFingerprints = new Map<string, number>();

function pruneMap(map: Map<string, number>, nowMs: number): void {
  for (const [key, expiresAt] of map.entries()) {
    if (expiresAt <= nowMs) {
      map.delete(key);
    }
  }
}

/** Reset in-memory guard state (for unit tests only). */
export function resetMutationGuardState(): void {
  consumedNonces.clear();
  executedFingerprints.clear();
}

/**
 * Deterministic canonical JSON serialization with sorted keys so confirmation
 * digests match regardless of argument key order.
 */
export function canonicalizeArgs(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeArgs).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => k !== CONFIRMATION_ARG_KEY && record[k] !== undefined)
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

/** Compute SHA-256 digest bound to the exact tool name and canonicalized arguments. */
export async function computeArgsDigest(
  toolName: string,
  args: Record<string, unknown>
): Promise<string> {
  const payload = `${toolName.trim().toLowerCase()}:${canonicalizeArgs(args)}`;
  return sha256Hex(payload);
}

/**
 * Strip the internal `_owner_confirmation` token before forwarding arguments
 * to the upstream DelhiveryOne MCP server.
 */
export function stripConfirmationArg(args: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k !== CONFIRMATION_ARG_KEY) {
      clean[k] = v;
    }
  }
  return clean;
}

/**
 * Issue a signed, expiring, single-use owner confirmation token bound to the
 * exact mutation tool name and arguments.
 */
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
  const cleanArgs = stripConfirmationArg(args);
  const argsDigest = await computeArgsDigest(normalizedTool, cleanArgs);
  const nonce = crypto.randomUUID();
  const expiresAtMs = nowMs + ttlMs;
  const message = `${normalizedTool}|${argsDigest}|${nonce}|${expiresAtMs}`;
  const signature = await hmacSha256Hex(secret, message);
  const confirmationToken = `${nonce}.${expiresAtMs}.${signature}`;

  return {
    confirmationToken,
    nonce,
    expiresAtMs,
    argsDigest,
  };
}

/**
 * Verify and consume an owner confirmation token.
 * Enforces:
 * 1. Secret configured
 * 2. Token format `<nonce>.<expiresAtMs>.<hmacHex>`
 * 3. Expiration check
 * 4. Constant-time HMAC-SHA256 signature bound to exact toolName + argsDigest
 * 5. Replay protection (single-use nonce)
 * 6. Duplicate prevention (same toolName + argsDigest blocked within dedup window)
 */
export async function verifyAndConsumeConfirmation(
  env: Env,
  toolName: string,
  args: Record<string, unknown>,
  confirmationToken: string | undefined,
  requestId: string,
  nowMs: number = Date.now(),
  dedupWindowMs: number = DEFAULT_DEDUP_WINDOW_MS
): Promise<ConfirmationCheckResult> {
  pruneMap(consumedNonces, nowMs);
  pruneMap(executedFingerprints, nowMs);

  const normalizedTool = toolName.trim().toLowerCase();
  const cleanArgs = stripConfirmationArg(args);
  const argsDigest = await computeArgsDigest(normalizedTool, cleanArgs);

  const secret = getSigningSecret(env);
  if (!secret) {
    console.log(
      JSON.stringify({
        event: "mutation_confirmation_denied",
        request_id: requestId,
        tool: normalizedTool,
        reason: "owner_key_not_configured",
        args_digest: argsDigest,
      })
    );
    return {
      valid: false,
      reason: "OWNER_APPROVAL_KEY is not configured; mutation tools are disabled",
      argsDigest,
    };
  }

  if (!confirmationToken || typeof confirmationToken !== "string") {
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

  const parts = confirmationToken.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "Invalid owner confirmation token format", argsDigest };
  }

  const [nonce, expiresAtStr, providedSig] = parts;
  const expiresAtMs = Number.parseInt(expiresAtStr, 10);
  if (!nonce || !Number.isFinite(expiresAtMs) || !providedSig) {
    return { valid: false, reason: "Malformed owner confirmation token", argsDigest };
  }

  if (nowMs > expiresAtMs) {
    console.log(
      JSON.stringify({
        event: "mutation_expired",
        request_id: requestId,
        tool: normalizedTool,
        nonce,
        args_digest: argsDigest,
      })
    );
    return { valid: false, reason: "Owner confirmation token has expired", argsDigest, nonce };
  }

  const message = `${normalizedTool}|${argsDigest}|${nonce}|${expiresAtMs}`;
  const expectedSig = await hmacSha256Hex(secret, message);
  if (!constantTimeEqual(providedSig, expectedSig)) {
    console.log(
      JSON.stringify({
        event: "mutation_confirmation_denied",
        request_id: requestId,
        tool: normalizedTool,
        nonce,
        reason: "signature_mismatch",
        args_digest: argsDigest,
      })
    );
    return {
      valid: false,
      reason: "Owner confirmation token signature does not match this exact operation and arguments",
      argsDigest,
      nonce,
    };
  }

  if (consumedNonces.has(nonce)) {
    console.log(
      JSON.stringify({
        event: "mutation_replayed",
        request_id: requestId,
        tool: normalizedTool,
        nonce,
        args_digest: argsDigest,
      })
    );
    return {
      valid: false,
      reason: "Owner confirmation token has already been used (replay blocked)",
      argsDigest,
      nonce,
    };
  }

  if (executedFingerprints.has(argsDigest)) {
    console.log(
      JSON.stringify({
        event: "mutation_duplicate_blocked",
        request_id: requestId,
        tool: normalizedTool,
        nonce,
        args_digest: argsDigest,
      })
    );
    return {
      valid: false,
      reason: "Duplicate mutation blocked within deduplication window",
      argsDigest,
      nonce,
    };
  }

  consumedNonces.set(nonce, expiresAtMs);
  executedFingerprints.set(argsDigest, nowMs + dedupWindowMs);

  console.log(
    JSON.stringify({
      event: "mutation_confirmation_accepted",
      request_id: requestId,
      tool: normalizedTool,
      nonce,
      args_digest: argsDigest,
    })
  );

  return { valid: true, argsDigest, nonce };
}
