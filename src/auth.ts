/**
 * Constant-time string comparison to avoid timing side-channels when validating
 * GATEWAY_API_KEY.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);

  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;

  for (let i = 0; i < maxLen; i++) {
    const aVal = i < aBytes.length ? aBytes[i] : 0;
    const bVal = i < bBytes.length ? bBytes[i] : 0;
    diff |= aVal ^ bVal;
  }

  return diff === 0;
}

/**
 * Extract client API key from Authorization: Bearer <key> or X-API-Key: <key>.
 */
export function extractApiKey(request: Request): string | null {
  const authHeader = request.headers.get("Authorization");
  if (authHeader) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (match && match[1].trim()) {
      return match[1].trim();
    }
    return null;
  }

  const apiKeyHeader = request.headers.get("X-API-Key");
  if (apiKeyHeader && apiKeyHeader.trim()) {
    return apiKeyHeader.trim();
  }

  return null;
}

/**
 * Authorize an incoming request against the configured GATEWAY_API_KEY.
 */
export function isAuthorized(request: Request, expectedKey: string): boolean {
  if (!expectedKey) return false;
  const provided = extractApiKey(request);
  if (!provided) return false;
  return constantTimeEqual(provided, expectedKey);
}
