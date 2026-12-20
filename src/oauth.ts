import { constantTimeEqual } from "./auth.ts";

/**
 * Stateless OAuth 2.1 Authorization Server for Cloudflare Workers Free Tier (₹0/month).
 *
 * Implements:
 * - RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
 * - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
 * - RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
 * - OAuth 2.1 Authorization Code + PKCE S256 (`GET/POST /oauth/authorize`)
 * - Token Endpoint (`POST /oauth/token`) supporting `authorization_code` and `refresh_token`
 * - Business-owner authorization gate via `OWNER_APPROVAL_KEY` (constant-time check)
 *
 * Zero paid storage (KV/D1/DO) is required: client registrations, authorization codes,
 * access tokens, and refresh tokens are HMAC-SHA256 signed with `OAUTH_SIGNING_SECRET`.
 * Note: single-use auth-code replay protection is enforced per isolate in memory.
 */

const ACCESS_TOKEN_TTL_SECONDS = 3600; // 1 hour
const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600; // 30 days
const AUTH_CODE_TTL_SECONDS = 60; // 1 minute
const SUPPORTED_SCOPE = "mcp:read";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Bounded in-isolate replay cache for authorization codes (jti -> expSec)
const usedAuthCodes = new Map<string, number>();

function pruneUsedCodes(nowSec: number): void {
  for (const [jti, exp] of usedAuthCodes.entries()) {
    if (exp <= nowSec) {
      usedAuthCodes.delete(jti);
    }
  }
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + "=".repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function hmacSign(data: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return base64UrlEncode(new Uint8Array(sig));
}

export async function signPayload(
  payload: Record<string, unknown>,
  secret: string
): Promise<string> {
  const body = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const sig = await hmacSign(body, secret);
  return `${body}.${sig}`;
}

export async function verifyPayload(
  token: string,
  secret: string
): Promise<Record<string, unknown> | null> {
  if (!secret || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;

  const expectedSig = await hmacSign(body, secret);
  if (!constantTimeEqual(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(decoder.decode(base64UrlDecode(body))) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return null;
    if (typeof parsed.exp === "number" && parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function computePkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

export function isAllowedRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === "https:") {
      return Boolean(parsed.hostname);
    }
    if (
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function getProtectedResourceMetadata(origin: string): Record<string, unknown> {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: [SUPPORTED_SCOPE],
  };
}

export function getAuthorizationServerMetadata(origin: string): Record<string, unknown> {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    scopes_supported: [SUPPORTED_SCOPE],
  };
}

export async function verifyOAuthAccessToken(
  token: string,
  signingSecret: string
): Promise<boolean> {
  if (!signingSecret) return false;
  const payload = await verifyPayload(token, signingSecret);
  if (!payload) return false;
  return payload.typ === "access" && payload.scope === SUPPORTED_SCOPE;
}

export async function handleRegister(
  request: Request,
  signingSecret: string,
  securityHeaders: Record<string, string>
): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return new Response(JSON.stringify({ error: "invalid_client_metadata" }), {
      status: 400,
      headers: { "Content-Type": "application/json", ...securityHeaders },
    });
  }

  const rawUris = body.redirect_uris;
  if (!Array.isArray(rawUris) || rawUris.length === 0) {
    return new Response(
      JSON.stringify({ error: "invalid_redirect_uri", error_description: "redirect_uris required" }),
      { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }

  const redirectUris = rawUris.filter((u): u is string => typeof u === "string");
  if (redirectUris.length !== rawUris.length || !redirectUris.every(isAllowedRedirectUri)) {
    return new Response(
      JSON.stringify({
        error: "invalid_redirect_uri",
        error_description: "All redirect_uris must use HTTPS (or http://localhost / 127.0.0.1)",
      }),
      { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }

  const clientName =
    typeof body.client_name === "string" && body.client_name.trim()
      ? body.client_name.trim().slice(0, 100)
      : "MCP Client";

  const iat = Math.floor(Date.now() / 1000);
  const clientId = await signPayload(
    { typ: "client", redirect_uris: redirectUris, client_name: clientName, iat },
    signingSecret
  );

  return new Response(
    JSON.stringify({
      client_id: clientId,
      client_id_issued_at: iat,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    }),
    { status: 201, headers: { "Content-Type": "application/json", ...securityHeaders } }
  );
}

export async function handleAuthorizeGet(
  request: Request,
  signingSecret: string,
  securityHeaders: Record<string, string>
): Promise<Response> {
  const url = new URL(request.url);
  const responseType = url.searchParams.get("response_type") ?? "";
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const codeChallenge = url.searchParams.get("code_challenge") ?? "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";

  if (responseType !== "code") {
    return new Response("Unsupported response_type (must be code)", {
      status: 400,
      headers: securityHeaders,
    });
  }
  if (codeChallengeMethod !== "S256" || !codeChallenge) {
    return new Response("PKCE S256 code_challenge is required", {
      status: 400,
      headers: securityHeaders,
    });
  }

  const client = await verifyPayload(clientId, signingSecret);
  if (!client || client.typ !== "client" || !Array.isArray(client.redirect_uris)) {
    return new Response("Invalid client_id", { status: 400, headers: securityHeaders });
  }
  if (!client.redirect_uris.includes(redirectUri) || !isAllowedRedirectUri(redirectUri)) {
    return new Response("Invalid redirect_uri", { status: 400, headers: securityHeaders });
  }

  const clientName = escapeHtml(String(client.client_name ?? "MCP Client"));
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize T-TRAXX DelhiveryOne MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 420px; margin: 48px auto; padding: 0 16px; color: #111; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 24px; }
    label { display: block; margin-top: 16px; font-weight: 600; font-size: 14px; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px; margin-top: 6px; border: 1px solid #bbb; border-radius: 6px; }
    button { margin-top: 18px; width: 100%; padding: 10px; background: #111; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .note { font-size: 12px; color: #555; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Read-Only Access</h2>
    <p><strong>${clientName}</strong> is requesting <code>${SUPPORTED_SCOPE}</code> access to your T-TRAXX DelhiveryOne MCP gateway.</p>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="S256" />
      <label for="owner_key">Business Owner Approval Passphrase</label>
      <input id="owner_key" name="owner_key" type="password" required autocomplete="off" />
      <button type="submit">Approve Read-Only Access</button>
    </form>
    <p class="note">Only verified read-only tools are permitted (wallet balance, shipment tracking, pickup status, tickets).</p>
  </div>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8", ...securityHeaders },
  });
}

export async function handleAuthorizePost(
  request: Request,
  signingSecret: string,
  ownerApprovalKey: string,
  securityHeaders: Record<string, string>
): Promise<Response> {
  const form = await request.formData();
  const clientId = String(form.get("client_id") ?? "");
  const redirectUri = String(form.get("redirect_uri") ?? "");
  const state = String(form.get("state") ?? "");
  const codeChallenge = String(form.get("code_challenge") ?? "");
  const codeChallengeMethod = String(form.get("code_challenge_method") ?? "");
  const ownerKey = String(form.get("owner_key") ?? "");

  if (codeChallengeMethod !== "S256" || !codeChallenge) {
    return new Response("PKCE S256 required", { status: 400, headers: securityHeaders });
  }

  const client = await verifyPayload(clientId, signingSecret);
  if (!client || client.typ !== "client" || !Array.isArray(client.redirect_uris)) {
    return new Response("Invalid client_id", { status: 400, headers: securityHeaders });
  }
  if (!client.redirect_uris.includes(redirectUri) || !isAllowedRedirectUri(redirectUri)) {
    return new Response("Invalid redirect_uri", { status: 400, headers: securityHeaders });
  }

  if (!ownerApprovalKey || !ownerKey || !constantTimeEqual(ownerKey, ownerApprovalKey)) {
    return new Response("Authorization denied: invalid owner approval passphrase", {
      status: 403,
      headers: securityHeaders,
    });
  }

  const exp = Math.floor(Date.now() / 1000) + AUTH_CODE_TTL_SECONDS;
  const code = await signPayload(
    {
      typ: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: codeChallenge,
      scope: SUPPORTED_SCOPE,
      jti: crypto.randomUUID(),
      exp,
    },
    signingSecret
  );

  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) {
    target.searchParams.set("state", state);
  }

  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), ...securityHeaders },
  });
}

export async function handleToken(
  request: Request,
  signingSecret: string,
  securityHeaders: Record<string, string>
): Promise<Response> {
  let params: URLSearchParams;
  const contentType = request.headers.get("Content-Type") ?? "";
  if (contentType.includes("application/json")) {
    const json = (await request.json().catch(() => ({}))) as Record<string, string>;
    params = new URLSearchParams(json);
  } else {
    params = new URLSearchParams(await request.text());
  }

  const grantType = params.get("grant_type") ?? "";
  const nowSec = Math.floor(Date.now() / 1000);
  pruneUsedCodes(nowSec);

  if (grantType === "authorization_code") {
    const code = params.get("code") ?? "";
    const clientId = params.get("client_id") ?? "";
    const redirectUri = params.get("redirect_uri") ?? "";
    const codeVerifier = params.get("code_verifier") ?? "";

    const payload = await verifyPayload(code, signingSecret);
    if (!payload || payload.typ !== "code") {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders },
      });
    }

    const jti = String(payload.jti ?? "");
    if (!jti || usedAuthCodes.has(jti)) {
      return new Response(
        JSON.stringify({ error: "invalid_grant", error_description: "Authorization code already used" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }

    if (payload.client_id !== clientId || payload.redirect_uri !== redirectUri) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders },
      });
    }

    if (!codeVerifier) {
      return new Response(JSON.stringify({ error: "invalid_grant", error_description: "code_verifier required" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders },
      });
    }

    const computedChallenge = await computePkceChallenge(codeVerifier);
    if (!constantTimeEqual(computedChallenge, String(payload.code_challenge ?? ""))) {
      return new Response(JSON.stringify({ error: "invalid_grant", error_description: "PKCE verification failed" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders },
      });
    }

    usedAuthCodes.set(jti, Number(payload.exp ?? nowSec + AUTH_CODE_TTL_SECONDS));

    const accessToken = await signPayload(
      { typ: "access", client_id: clientId, scope: SUPPORTED_SCOPE, jti: crypto.randomUUID(), exp: nowSec + ACCESS_TOKEN_TTL_SECONDS },
      signingSecret
    );
    const refreshToken = await signPayload(
      { typ: "refresh", client_id: clientId, scope: SUPPORTED_SCOPE, jti: crypto.randomUUID(), exp: nowSec + REFRESH_TOKEN_TTL_SECONDS },
      signingSecret
    );

    return new Response(
      JSON.stringify({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: refreshToken,
        scope: SUPPORTED_SCOPE,
      }),
      { status: 200, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }

  if (grantType === "refresh_token") {
    const refreshToken = params.get("refresh_token") ?? "";
    const clientId = params.get("client_id") ?? "";
    const payload = await verifyPayload(refreshToken, signingSecret);

    if (!payload || payload.typ !== "refresh" || (clientId && payload.client_id !== clientId)) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders },
      });
    }

    const newAccessToken = await signPayload(
      {
        typ: "access",
        client_id: payload.client_id,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
      },
      signingSecret
    );
    const newRefreshToken = await signPayload(
      {
        typ: "refresh",
        client_id: payload.client_id,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + REFRESH_TOKEN_TTL_SECONDS,
      },
      signingSecret
    );

    return new Response(
      JSON.stringify({
        access_token: newAccessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: newRefreshToken,
        scope: SUPPORTED_SCOPE,
      }),
      { status: 200, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }

  return new Response(JSON.stringify({ error: "unsupported_grant_type" }), {
    status: 400,
    headers: { "Content-Type": "application/json", ...securityHeaders },
  });
}
