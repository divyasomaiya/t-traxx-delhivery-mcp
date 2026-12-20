// src/auth.ts
function constantTimeEqual(a, b) {
  const encoder2 = new TextEncoder();
  const aBytes = encoder2.encode(a);
  const bBytes = encoder2.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    const aVal = i < aBytes.length ? aBytes[i] : 0;
    const bVal = i < bBytes.length ? bBytes[i] : 0;
    diff |= aVal ^ bVal;
  }
  return diff === 0;
}
function extractApiKey(request) {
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
function isAuthorized(request, expectedKey) {
  if (!expectedKey) return false;
  const provided = extractApiKey(request);
  if (!provided) return false;
  return constantTimeEqual(provided, expectedKey);
}

// src/config.ts
function buildTokenUrl(authUrl, realm) {
  const base = authUrl.trim().replace(/\/+$/, "");
  const cleanRealm = realm.trim();
  if (!base.startsWith("https://")) {
    throw new Error("D1_AUTH_URL must use HTTPS");
  }
  if (!cleanRealm) {
    throw new Error("D1_REALM is required");
  }
  return `${base}/realms/${encodeURIComponent(cleanRealm)}/protocol/openid-connect/token`;
}
function loadConfig(env) {
  const authUrl = (env.D1_AUTH_URL ?? "").trim();
  const mcpUrl = (env.D1_MCP_URL ?? "").trim();
  const realm = (env.D1_REALM ?? "").trim();
  const clientId = (env.D1_CLIENT_ID ?? "").trim();
  const clientSecret = (env.D1_CLIENT_SECRET ?? "").trim();
  const clientCms = (env.D1_CLIENT_CMS ?? "").trim();
  const userEmail = (env.D1_USER_EMAIL ?? "").trim() || "--";
  const gatewayApiKey = (env.GATEWAY_API_KEY ?? "").trim();
  if (!authUrl.startsWith("https://")) {
    throw new Error("Configuration error: D1_AUTH_URL must use HTTPS");
  }
  if (!mcpUrl.startsWith("https://")) {
    throw new Error("Configuration error: D1_MCP_URL must use HTTPS");
  }
  const missing = [];
  if (!realm) missing.push("D1_REALM");
  if (!clientId) missing.push("D1_CLIENT_ID");
  if (!clientSecret) missing.push("D1_CLIENT_SECRET");
  if (!clientCms) missing.push("D1_CLIENT_CMS");
  if (!gatewayApiKey) missing.push("GATEWAY_API_KEY");
  if (missing.length > 0) {
    throw new Error(`Configuration error: missing required secrets (${missing.join(", ")})`);
  }
  return {
    authUrl,
    mcpUrl,
    tokenUrl: buildTokenUrl(authUrl, realm),
    realm,
    clientId,
    clientSecret,
    clientCms,
    userEmail,
    gatewayApiKey
  };
}
function getSecretStatus(env) {
  return {
    D1_AUTH_URL: Boolean((env.D1_AUTH_URL ?? "").trim()),
    D1_MCP_URL: Boolean((env.D1_MCP_URL ?? "").trim()),
    D1_REALM: Boolean((env.D1_REALM ?? "").trim()),
    D1_CLIENT_ID: Boolean((env.D1_CLIENT_ID ?? "").trim()),
    D1_CLIENT_SECRET: Boolean((env.D1_CLIENT_SECRET ?? "").trim()),
    D1_CLIENT_CMS: Boolean((env.D1_CLIENT_CMS ?? "").trim()),
    GATEWAY_API_KEY: Boolean((env.GATEWAY_API_KEY ?? "").trim()),
    OAUTH_SIGNING_SECRET: Boolean((env.OAUTH_SIGNING_SECRET ?? "").trim()),
    OWNER_APPROVAL_KEY: Boolean((env.OWNER_APPROVAL_KEY ?? "").trim())
  };
}

// src/oauth.ts
var ACCESS_TOKEN_TTL_SECONDS = 3600;
var REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600;
var AUTH_CODE_TTL_SECONDS = 60;
var SUPPORTED_SCOPE = "mcp:read";
var PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlDecode(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - padded.length % 4) % 4;
  const binary = atob(padded + "=".repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
async function hmacSign(data, secret) {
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
async function signPayload(payload, secret) {
  const body = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const sig = await hmacSign(body, secret);
  return `${body}.${sig}`;
}
async function verifyPayload(token, secret) {
  if (!secret || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const expectedSig = await hmacSign(body, secret);
  if (!constantTimeEqual(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(decoder.decode(base64UrlDecode(body)));
    if (!parsed || typeof parsed !== "object") return null;
    if (typeof parsed.exp === "number" && parsed.exp < Math.floor(Date.now() / 1e3)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
async function computePkceChallenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}
function isValidPkceVerifier(verifier) {
  return PKCE_VERIFIER_RE.test(verifier);
}
function isAllowedRedirectUri(uri) {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === "https:") {
      return Boolean(parsed.hostname);
    }
    if (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}
async function consumeToken(db, jti, expiresAt) {
  if (!jti || !Number.isFinite(expiresAt)) {
    return false;
  }
  const result = await db.prepare("INSERT OR IGNORE INTO oauth_consumed (jti, expires_at) VALUES (?, ?)").bind(jti, expiresAt).run();
  return result.success && result.meta.changes === 1;
}
async function cleanupExpiredTokens(db, nowSec) {
  try {
    await db.prepare("DELETE FROM oauth_consumed WHERE expires_at <= ?").bind(nowSec).run();
  } catch {
  }
}
function escapeHtml(value) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function getProtectedResourceMetadata(origin) {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: [SUPPORTED_SCOPE]
  };
}
function getAuthorizationServerMetadata(origin) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [SUPPORTED_SCOPE]
  };
}
async function verifyOAuthAccessToken(token, signingSecret, expectedAudience) {
  if (!signingSecret) return false;
  const payload = await verifyPayload(token, signingSecret);
  if (!payload) return false;
  if (payload.typ !== "access" || payload.scope !== SUPPORTED_SCOPE) return false;
  if (expectedAudience && payload.aud !== expectedAudience) return false;
  return true;
}
async function handleRegister(request, signingSecret, securityHeaders) {
  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "invalid_client_metadata" }), {
      status: 400,
      headers: { "Content-Type": "application/json", ...securityHeaders }
    });
  }
  const rawUris = body.redirect_uris;
  if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10) {
    return new Response(
      JSON.stringify({
        error: "invalid_redirect_uri",
        error_description: "redirect_uris must contain 1 to 10 entries"
      }),
      { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }
  const redirectUris = rawUris.filter((u) => typeof u === "string");
  if (redirectUris.length !== rawUris.length || !redirectUris.every(isAllowedRedirectUri)) {
    return new Response(
      JSON.stringify({
        error: "invalid_redirect_uri",
        error_description: "All redirect_uris must use HTTPS (or http://localhost / 127.0.0.1)"
      }),
      { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }
  const clientName = typeof body.client_name === "string" && body.client_name.trim() ? body.client_name.trim().slice(0, 100) : "MCP Client";
  const iat = Math.floor(Date.now() / 1e3);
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
      token_endpoint_auth_method: "none"
    }),
    { status: 201, headers: { "Content-Type": "application/json", ...securityHeaders } }
  );
}
async function handleAuthorizeGet(request, signingSecret, securityHeaders) {
  const url = new URL(request.url);
  const responseType = url.searchParams.get("response_type") ?? "";
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const codeChallenge = url.searchParams.get("code_challenge") ?? "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";
  const resource = url.searchParams.get("resource") ?? `${url.origin}/mcp`;
  if (responseType !== "code") {
    return new Response("Unsupported response_type (must be code)", {
      status: 400,
      headers: securityHeaders
    });
  }
  if (codeChallengeMethod !== "S256" || !codeChallenge) {
    return new Response("PKCE S256 code_challenge is required", {
      status: 400,
      headers: securityHeaders
    });
  }
  if (resource !== `${url.origin}/mcp`) {
    return new Response("Invalid resource parameter", {
      status: 400,
      headers: securityHeaders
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
      <input type="hidden" name="resource" value="${escapeHtml(resource)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="S256" />
      <label for="owner_key">Business Owner Approval Passphrase</label>
      <input id="owner_key" name="owner_key" type="password" required autocomplete="off" />
      <button type="submit">Approve Read-Only Access</button>
    </form>
    <p class="note">Only verified read-only tools are permitted (mutation tools are blocked).</p>
  </div>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8", ...securityHeaders }
  });
}
async function handleAuthorizePost(request, signingSecret, ownerApprovalKey, securityHeaders) {
  const url = new URL(request.url);
  const expectedResource = `${url.origin}/mcp`;
  const form = await request.formData();
  const clientId = String(form.get("client_id") ?? "");
  const redirectUri = String(form.get("redirect_uri") ?? "");
  const state = String(form.get("state") ?? "");
  const resource = String(form.get("resource") ?? expectedResource);
  const codeChallenge = String(form.get("code_challenge") ?? "");
  const codeChallengeMethod = String(form.get("code_challenge_method") ?? "");
  const ownerKey = String(form.get("owner_key") ?? "");
  if (codeChallengeMethod !== "S256" || !codeChallenge) {
    return new Response("PKCE S256 required", { status: 400, headers: securityHeaders });
  }
  if (resource !== expectedResource) {
    return new Response("Invalid resource parameter", { status: 400, headers: securityHeaders });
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
      headers: securityHeaders
    });
  }
  const exp = Math.floor(Date.now() / 1e3) + AUTH_CODE_TTL_SECONDS;
  const code = await signPayload(
    {
      typ: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: codeChallenge,
      aud: expectedResource,
      scope: SUPPORTED_SCOPE,
      jti: crypto.randomUUID(),
      exp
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
    headers: { Location: target.toString(), ...securityHeaders }
  });
}
async function handleToken(request, signingSecret, oauthStateDb, securityHeaders) {
  if (!oauthStateDb) {
    return new Response(
      JSON.stringify({
        error: "server_error",
        error_description: "OAuth state store unavailable"
      }),
      { status: 503, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }
  const url = new URL(request.url);
  const expectedAudience = `${url.origin}/mcp`;
  let params;
  const contentType = request.headers.get("Content-Type") ?? "";
  if (contentType.includes("application/json")) {
    const json = await request.json().catch(() => ({}));
    params = new URLSearchParams(json);
  } else {
    params = new URLSearchParams(await request.text());
  }
  const grantType = params.get("grant_type") ?? "";
  const nowSec = Math.floor(Date.now() / 1e3);
  if (grantType === "authorization_code") {
    const code = params.get("code") ?? "";
    const clientId = params.get("client_id") ?? "";
    const redirectUri = params.get("redirect_uri") ?? "";
    const codeVerifier = params.get("code_verifier") ?? "";
    const payload = await verifyPayload(code, signingSecret);
    if (!payload || payload.typ !== "code") {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    if (payload.aud !== expectedAudience) {
      return new Response(JSON.stringify({ error: "invalid_grant", error_description: "Invalid audience" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    if (!clientId || payload.client_id !== clientId || payload.redirect_uri !== redirectUri) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    if (!codeVerifier || !isValidPkceVerifier(codeVerifier)) {
      return new Response(
        JSON.stringify({ error: "invalid_grant", error_description: "Invalid PKCE code_verifier" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    const computedChallenge = await computePkceChallenge(codeVerifier);
    if (!constantTimeEqual(computedChallenge, String(payload.code_challenge ?? ""))) {
      return new Response(
        JSON.stringify({ error: "invalid_grant", error_description: "PKCE verification failed" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    const jti = String(payload.jti ?? "");
    const exp = Number(payload.exp ?? 0);
    let consumed = false;
    try {
      consumed = await consumeToken(oauthStateDb, jti, exp);
    } catch {
      return new Response(
        JSON.stringify({
          error: "server_error",
          error_description: "OAuth state store error"
        }),
        { status: 503, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    if (!consumed) {
      return new Response(
        JSON.stringify({ error: "invalid_grant", error_description: "Authorization code already used" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    const accessToken = await signPayload(
      {
        typ: "access",
        client_id: clientId,
        aud: expectedAudience,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + ACCESS_TOKEN_TTL_SECONDS
      },
      signingSecret
    );
    const refreshToken = await signPayload(
      {
        typ: "refresh",
        client_id: clientId,
        aud: expectedAudience,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + REFRESH_TOKEN_TTL_SECONDS
      },
      signingSecret
    );
    await cleanupExpiredTokens(oauthStateDb, nowSec);
    return new Response(
      JSON.stringify({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: refreshToken,
        scope: SUPPORTED_SCOPE
      }),
      { status: 200, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }
  if (grantType === "refresh_token") {
    const refreshToken = params.get("refresh_token") ?? "";
    const clientId = params.get("client_id") ?? "";
    if (!clientId) {
      return new Response(
        JSON.stringify({ error: "invalid_request", error_description: "client_id is required" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    const payload = await verifyPayload(refreshToken, signingSecret);
    if (!payload || payload.typ !== "refresh") {
      return new Response(JSON.stringify({ error: "invalid_grant" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    if (payload.client_id !== clientId) {
      return new Response(JSON.stringify({ error: "invalid_grant", error_description: "Client mismatch" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    if (payload.aud !== expectedAudience) {
      return new Response(JSON.stringify({ error: "invalid_grant", error_description: "Invalid audience" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...securityHeaders }
      });
    }
    const jti = String(payload.jti ?? "");
    const exp = Number(payload.exp ?? 0);
    let consumed = false;
    try {
      consumed = await consumeToken(oauthStateDb, jti, exp);
    } catch {
      return new Response(
        JSON.stringify({
          error: "server_error",
          error_description: "OAuth state store error"
        }),
        { status: 503, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    if (!consumed) {
      return new Response(
        JSON.stringify({ error: "invalid_grant", error_description: "Refresh token already used" }),
        { status: 400, headers: { "Content-Type": "application/json", ...securityHeaders } }
      );
    }
    const newAccessToken = await signPayload(
      {
        typ: "access",
        client_id: clientId,
        aud: expectedAudience,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + ACCESS_TOKEN_TTL_SECONDS
      },
      signingSecret
    );
    const newRefreshToken = await signPayload(
      {
        typ: "refresh",
        client_id: clientId,
        aud: expectedAudience,
        scope: SUPPORTED_SCOPE,
        jti: crypto.randomUUID(),
        exp: nowSec + REFRESH_TOKEN_TTL_SECONDS
      },
      signingSecret
    );
    await cleanupExpiredTokens(oauthStateDb, nowSec);
    return new Response(
      JSON.stringify({
        access_token: newAccessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: newRefreshToken,
        scope: SUPPORTED_SCOPE
      }),
      { status: 200, headers: { "Content-Type": "application/json", ...securityHeaders } }
    );
  }
  return new Response(JSON.stringify({ error: "unsupported_grant_type" }), {
    status: 400,
    headers: { "Content-Type": "application/json", ...securityHeaders }
  });
}

// src/token-manager.ts
var MAX_RETRIES = 3;
var REFRESH_BUFFER_MS = 3e4;
var DEFAULT_EXPIRES_IN_SECONDS = 300;
var DEFAULT_TIMEOUT_MS = 1e4;
var TokenManager = class {
  tokenUrl;
  clientId;
  clientSecret;
  fetchImpl;
  now;
  sleep;
  timeoutMs;
  cache = null;
  constructor(options) {
    if (!options.tokenUrl.startsWith("https://")) {
      throw new Error("Token URL must use HTTPS");
    }
    this.tokenUrl = options.tokenUrl;
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }
  async getToken(requestId) {
    if (this.cache && this.now() < this.cache.expiresAtMs - REFRESH_BUFFER_MS) {
      return this.cache.accessToken;
    }
    return this.mintToken(requestId ?? crypto.randomUUID());
  }
  invalidate() {
    this.cache = null;
  }
  async mintToken(requestId) {
    let lastErrorMessage = "unknown error";
    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const body = new URLSearchParams({
          grant_type: "client_credentials",
          client_id: this.clientId,
          client_secret: this.clientSecret
        });
        const response = await this.fetchImpl(this.tokenUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Request-ID": requestId
          },
          body: body.toString(),
          signal: controller.signal
        });
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }
        const data = await response.json();
        const accessToken = typeof data.access_token === "string" && data.access_token.trim().length > 0 ? data.access_token : null;
        if (!accessToken) {
          const keys = Object.keys(data).join(", ");
          throw new Error(`Auth server returned HTTP 200 without access_token (keys: ${keys})`);
        }
        const expiresIn = typeof data.expires_in === "number" && Number.isFinite(data.expires_in) && data.expires_in > 0 ? data.expires_in : DEFAULT_EXPIRES_IN_SECONDS;
        this.cache = {
          accessToken,
          expiresAtMs: this.now() + expiresIn * 1e3
        };
        return accessToken;
      } catch (err) {
        lastErrorMessage = err instanceof Error ? err.message : "token mint failure";
        if (attempt < MAX_RETRIES - 1) {
          const backoffMs = Math.pow(2, attempt) * 1e3 + Math.random() * 1e3;
          await this.sleep(backoffMs);
        }
      } finally {
        clearTimeout(timeoutId);
      }
    }
    throw new Error(
      `Failed to mint upstream access token after ${MAX_RETRIES} attempts (request_id=${requestId}, reason=${lastErrorMessage})`
    );
  }
};

// src/tool-policy.ts
var BLOCKED_NAME_PATTERNS = [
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
  /assign/i
];
var VERIFIED_READ_ONLY_TOOLS = /* @__PURE__ */ new Set([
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
  "get_dashboard"
]);
function evaluateToolPolicy(toolName) {
  const normalized = toolName.trim().toLowerCase();
  if (!normalized) {
    return { allowed: false, reason: "Empty tool name is not permitted" };
  }
  for (const pattern of BLOCKED_NAME_PATTERNS) {
    if (pattern.test(normalized)) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" is blocked by read-only policy (mutation/restricted operation)`
      };
    }
  }
  if (VERIFIED_READ_ONLY_TOOLS.has(normalized)) {
    return { allowed: true };
  }
  return {
    allowed: false,
    reason: `Tool "${toolName}" is not in the verified exact-name read-only allowlist`
  };
}

// src/upstream-client.ts
var TOOLS_CACHE_TTL_MS = 3e5;
var MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
var UPSTREAM_TIMEOUT_MS = 3e4;
function parseSseOrJson(text) {
  const lines = text.trim().split("\n");
  for (const line of lines) {
    if (line.startsWith("data: ")) {
      return JSON.parse(line.slice(6));
    }
  }
  return JSON.parse(text);
}
function extractUpstreamRequestId(headers, body) {
  for (const name of ["X-Request-ID", "X-Request-Id", "x-request-id", "X-Amzn-RequestId"]) {
    const val = headers.get(name);
    if (val) return val;
  }
  if (body) {
    for (const key of ["request_id", "requestID", "requestId"]) {
      if (body[key]) return String(body[key]);
    }
    for (const nestedKey of ["result", "error"]) {
      const nested = body[nestedKey];
      if (nested && typeof nested === "object") {
        const record = nested;
        for (const key of ["request_id", "requestID", "requestId"]) {
          if (record[key]) return String(record[key]);
        }
      }
    }
  }
  return null;
}
var UpstreamMcpClient = class {
  config;
  tokenManager;
  fetchImpl;
  now;
  toolsCache = null;
  toolsFetchedAtMs = 0;
  constructor(options) {
    this.config = options.config;
    this.tokenManager = options.tokenManager;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? (() => Date.now());
  }
  async buildHeaders(requestId) {
    const token = await this.tokenManager.getToken(requestId);
    return {
      Authorization: `Bearer ${token}`,
      "x-hq-client-id": this.config.clientCms,
      "X-UCP-User-Email": this.config.userEmail,
      "X-UCP-Realm": this.config.realm,
      "X-Request-ID": requestId,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream"
    };
  }
  async postRpc(method, params, requestId) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
    try {
      const headers = await this.buildHeaders(requestId);
      const response = await this.fetchImpl(this.config.mcpUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method,
          params
        }),
        signal: controller.signal
      });
      if (!response.ok) {
        if (response.status === 401) {
          this.tokenManager.invalidate();
        }
        const upstreamRequestId2 = extractUpstreamRequestId(response.headers);
        const suffix = upstreamRequestId2 ? ` upstream_request_id=${upstreamRequestId2}` : "";
        throw new Error(
          `Upstream MCP gateway returned HTTP ${response.status} (request_id=${requestId}${suffix})`
        );
      }
      const contentLengthHeader = response.headers.get("content-length");
      if (contentLengthHeader) {
        const len = Number.parseInt(contentLengthHeader, 10);
        if (Number.isFinite(len) && len > MAX_RESPONSE_BYTES) {
          throw new Error(`Upstream response exceeded size limit (${len} bytes)`);
        }
      }
      const text = await response.text();
      if (text.length > MAX_RESPONSE_BYTES) {
        throw new Error("Upstream response body exceeded size limit");
      }
      const data = parseSseOrJson(text);
      const upstreamRequestId = extractUpstreamRequestId(response.headers, data);
      return { data, upstreamRequestId };
    } finally {
      clearTimeout(timeoutId);
    }
  }
  async listTools(requestId) {
    if (this.toolsCache && this.now() - this.toolsFetchedAtMs < TOOLS_CACHE_TTL_MS) {
      return this.toolsCache;
    }
    const { data } = await this.postRpc("tools/list", {}, requestId);
    const result = data.result ?? {};
    const rawTools = Array.isArray(result.tools) ? result.tools : [];
    const tools = rawTools.filter((item) => Boolean(item && typeof item === "object" && typeof item.name === "string")).map((tool) => ({
      name: String(tool.name),
      description: typeof tool.description === "string" ? tool.description : "",
      inputSchema: tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : { type: "object", properties: {} }
    }));
    this.toolsCache = tools;
    this.toolsFetchedAtMs = this.now();
    return tools;
  }
  async callTool(name, args, requestId) {
    const { data } = await this.postRpc("tools/call", { name, arguments: args }, requestId);
    if (data.error) {
      throw new Error(`Upstream tool error (request_id=${requestId})`);
    }
    return data.result ?? { content: [] };
  }
};

// src/index.ts
var SERVER_NAME = "t-traxx-delhivery-mcp";
var SERVER_VERSION = "1.1.0";
var MCP_PROTOCOL_VERSION = "2024-11-05";
var SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store"
};
function jsonResponse(body, status = 200, extraHeaders) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...SECURITY_HEADERS,
      ...extraHeaders
    }
  });
}
function rpcError(id, code, message, requestId) {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      data: { request_id: requestId }
    }
  };
}
var cachedTokenManagerKey = "";
var cachedTokenManager = null;
var cachedUpstreamClient = null;
function getUpstreamClient(env, fetchImpl) {
  const config = loadConfig(env);
  const key = `${config.tokenUrl}|${config.clientId}|${config.clientCms}|${config.mcpUrl}`;
  if (!fetchImpl && cachedUpstreamClient && cachedTokenManager && cachedTokenManagerKey === key) {
    return { client: cachedUpstreamClient, gatewayApiKey: config.gatewayApiKey };
  }
  const tokenManager = new TokenManager({
    tokenUrl: config.tokenUrl,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    fetchImpl
  });
  const client = new UpstreamMcpClient({
    config,
    tokenManager,
    fetchImpl
  });
  if (!fetchImpl) {
    cachedTokenManagerKey = key;
    cachedTokenManager = tokenManager;
    cachedUpstreamClient = client;
  }
  return { client, gatewayApiKey: config.gatewayApiKey };
}
async function handleRequest(request, env, fetchImpl) {
  const requestId = crypto.randomUUID();
  const url = new URL(request.url);
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...SECURITY_HEADERS,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, X-API-Key, Content-Type"
      }
    });
  }
  if (url.pathname === "/health" && request.method === "GET") {
    const secrets = getSecretStatus(env);
    const coreReady = secrets.D1_AUTH_URL && secrets.D1_MCP_URL && secrets.D1_REALM && secrets.D1_CLIENT_ID && secrets.D1_CLIENT_SECRET && secrets.D1_CLIENT_CMS && secrets.GATEWAY_API_KEY;
    const oauthEnabled = Boolean(
      secrets.OAUTH_SIGNING_SECRET && secrets.OWNER_APPROVAL_KEY && env.OAUTH_STATE
    );
    return jsonResponse({
      service: SERVER_NAME,
      version: SERVER_VERSION,
      mode: "read-only",
      protocol_reference: "d1-mcp-mint==1.0.7",
      ready: coreReady,
      oauth_enabled: oauthEnabled,
      oauth_state_bound: Boolean(env.OAUTH_STATE),
      secrets_configured: secrets,
      request_id: requestId
    });
  }
  const origin = url.origin;
  if (url.pathname === "/.well-known/oauth-protected-resource" && request.method === "GET") {
    return jsonResponse(getProtectedResourceMetadata(origin));
  }
  if (url.pathname === "/.well-known/oauth-authorization-server" && request.method === "GET") {
    return jsonResponse(getAuthorizationServerMetadata(origin));
  }
  const oauthSigningSecret = (env.OAUTH_SIGNING_SECRET ?? "").trim();
  const ownerApprovalKey = (env.OWNER_APPROVAL_KEY ?? "").trim();
  const oauthStateDb = env.OAUTH_STATE;
  if (url.pathname === "/oauth/register" && request.method === "POST") {
    if (!oauthSigningSecret) {
      return jsonResponse({ error: "oauth_not_configured", request_id: requestId }, 503);
    }
    return handleRegister(request, oauthSigningSecret, SECURITY_HEADERS);
  }
  if (url.pathname === "/oauth/authorize") {
    if (!oauthSigningSecret || !ownerApprovalKey || !oauthStateDb) {
      return jsonResponse({ error: "oauth_not_configured", request_id: requestId }, 503);
    }
    if (request.method === "GET") {
      return handleAuthorizeGet(request, oauthSigningSecret, SECURITY_HEADERS);
    }
    if (request.method === "POST") {
      return handleAuthorizePost(request, oauthSigningSecret, ownerApprovalKey, SECURITY_HEADERS);
    }
    return jsonResponse({ error: "Method not allowed", request_id: requestId }, 405);
  }
  if (url.pathname === "/oauth/token" && request.method === "POST") {
    if (!oauthSigningSecret || !oauthStateDb) {
      return jsonResponse({ error: "oauth_not_configured", request_id: requestId }, 503);
    }
    return handleToken(request, oauthSigningSecret, oauthStateDb, SECURITY_HEADERS);
  }
  if (url.pathname !== "/mcp") {
    return jsonResponse({ error: "Not found", request_id: requestId }, 404);
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed", request_id: requestId }, 405, {
      Allow: "POST, OPTIONS"
    });
  }
  let gatewayApiKey;
  let client;
  try {
    const initialized = getUpstreamClient(env, fetchImpl);
    client = initialized.client;
    gatewayApiKey = initialized.gatewayApiKey;
  } catch (err) {
    return jsonResponse(
      rpcError(
        null,
        -32e3,
        err instanceof Error ? err.message : "Gateway configuration error",
        requestId
      ),
      503
    );
  }
  const bearerToken = extractApiKey(request);
  const apiKeyOk = isAuthorized(request, gatewayApiKey);
  const oauthOk = !apiKeyOk && bearerToken && oauthSigningSecret ? await verifyOAuthAccessToken(bearerToken, oauthSigningSecret, `${origin}/mcp`) : false;
  if (!apiKeyOk && !oauthOk) {
    return jsonResponse(
      rpcError(null, -32001, "Unauthorized: invalid or missing API key or OAuth token", requestId),
      401,
      {
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`
      }
    );
  }
  let body;
  try {
    const parsed = await request.json();
    if (!parsed || parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string") {
      return jsonResponse(rpcError(null, -32600, "Invalid JSON-RPC 2.0 request", requestId), 400);
    }
    body = parsed;
  } catch {
    return jsonResponse(rpcError(null, -32700, "Parse error: invalid JSON", requestId), 400);
  }
  const rpcId = body.id ?? null;
  try {
    switch (body.method) {
      case "initialize": {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false }
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION
            }
          }
        });
      }
      case "notifications/initialized": {
        return new Response(null, { status: 202, headers: SECURITY_HEADERS });
      }
      case "ping": {
        return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: {} });
      }
      case "tools/list": {
        const allTools = await client.listTools(requestId);
        const filteredTools = allTools.filter((tool) => evaluateToolPolicy(tool.name).allowed);
        console.log(
          JSON.stringify({
            event: "mcp_tools_list",
            request_id: requestId,
            upstream_count: allTools.length,
            allowed_count: filteredTools.length
          })
        );
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpcId,
          result: { tools: filteredTools }
        });
      }
      case "tools/call": {
        const params = body.params ?? {};
        const toolName = typeof params.name === "string" ? params.name : "";
        const toolArgs = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
        const policy = evaluateToolPolicy(toolName);
        console.log(
          JSON.stringify({
            event: "mcp_tools_call",
            request_id: requestId,
            tool: toolName,
            allowed: policy.allowed
          })
        );
        if (!policy.allowed) {
          return jsonResponse(
            rpcError(rpcId, -32003, policy.reason ?? "Tool blocked by read-only policy", requestId),
            403
          );
        }
        const result = await client.callTool(toolName, toolArgs, requestId);
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpcId,
          result
        });
      }
      default: {
        return jsonResponse(
          rpcError(rpcId, -32601, `Method not found: ${body.method}`, requestId),
          404
        );
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "Upstream gateway failure";
    return jsonResponse(rpcError(rpcId, -32002, message, requestId), 502);
  }
}
var index_default = {
  async fetch(request, env) {
    return handleRequest(request, env);
  }
};
export {
  index_default as default,
  handleRequest
};
