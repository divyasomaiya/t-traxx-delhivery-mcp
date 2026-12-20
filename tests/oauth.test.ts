import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { handleRequest } from "../src/index.ts";
import { computePkceChallenge, isAllowedRedirectUri } from "../src/oauth.ts";
import type { Env } from "../src/types.ts";

const ORIGIN = "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev";
const OAUTH_ENV: Env = {
  D1_AUTH_URL: "https://ucp-auth.delhivery.com/holyknight",
  D1_MCP_URL: "https://mcp-client.delhivery.com/mcp",
  D1_REALM: "test-realm",
  D1_CLIENT_ID: "test-client-id",
  D1_CLIENT_SECRET: "test-client-secret",
  D1_CLIENT_CMS: "cms::client::test-uuid",
  GATEWAY_API_KEY: "test-gateway-key-123",
  OAUTH_SIGNING_SECRET: "unit-test-hmac-signing-secret-32-chars",
  OWNER_APPROVAL_KEY: "owner-passphrase-for-tests",
};

describe("OAuth 2.1 discovery & redirect validation", () => {
  it("serves RFC 9728 protected resource metadata and RFC 8414 auth server metadata", async () => {
    const pr = await handleRequest(new Request(`${ORIGIN}/.well-known/oauth-protected-resource`), OAUTH_ENV);
    assert.equal(pr.status, 200);
    const prBody = (await pr.json()) as Record<string, unknown>;
    assert.equal(prBody.resource, `${ORIGIN}/mcp`);
    assert.deepEqual(prBody.authorization_servers, [ORIGIN]);

    const as = await handleRequest(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`), OAUTH_ENV);
    assert.equal(as.status, 200);
    const asBody = (await as.json()) as Record<string, unknown>;
    assert.equal(asBody.issuer, ORIGIN);
    assert.equal(asBody.authorization_endpoint, `${ORIGIN}/oauth/authorize`);
    assert.equal(asBody.token_endpoint, `${ORIGIN}/oauth/token`);
    assert.equal(asBody.registration_endpoint, `${ORIGIN}/oauth/register`);
    assert.deepEqual(asBody.code_challenge_methods_supported, ["S256"]);
  });

  it("returns WWW-Authenticate resource_metadata header on unauthenticated /mcp", async () => {
    const res = await handleRequest(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      OAUTH_ENV
    );
    assert.equal(res.status, 401);
    const wwwAuth = res.headers.get("WWW-Authenticate") ?? "";
    assert.match(wwwAuth, /resource_metadata=/);
    assert.match(wwwAuth, /oauth-protected-resource/);
  });

  it("validates redirect_uris strictly", () => {
    assert.equal(isAllowedRedirectUri("https://chatgpt.com/aip/callback"), true);
    assert.equal(isAllowedRedirectUri("http://localhost:3000/cb"), true);
    assert.equal(isAllowedRedirectUri("http://127.0.0.1:8080/cb"), true);
    assert.equal(isAllowedRedirectUri("http://evil.example.com/cb"), false);
    assert.equal(isAllowedRedirectUri("javascript:alert(1)"), false);
  });
});

describe("OAuth 2.1 full PKCE flow, owner gate & replay protection", () => {
  it("completes register -> authorize (owner approval) -> token -> /mcp -> refresh", async () => {
    const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await computePkceChallenge(verifier);

    // 1. Dynamic client registration
    const regRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "ChatGPT Connector",
          redirect_uris: [redirectUri],
        }),
      }),
      OAUTH_ENV
    );
    assert.equal(regRes.status, 201);
    const { client_id: clientId } = (await regRes.json()) as { client_id: string };
    assert.ok(clientId);

    // 2. GET /oauth/authorize renders owner approval form
    const authGet = await handleRequest(
      new Request(
        `${ORIGIN}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=xyz&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`
      ),
      OAUTH_ENV
    );
    assert.equal(authGet.status, 200);
    assert.match(await authGet.text(), /Business Owner Approval Passphrase/);

    // 3. Wrong owner passphrase is rejected (403)
    const badForm = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      state: "xyz",
      code_challenge: challenge,
      code_challenge_method: "S256",
      owner_key: "wrong-passphrase",
    });
    const deniedRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: badForm.toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(deniedRes.status, 403);

    // 4. Correct owner passphrase redirects with authorization code
    const okForm = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      state: "xyz",
      code_challenge: challenge,
      code_challenge_method: "S256",
      owner_key: OAUTH_ENV.OWNER_APPROVAL_KEY!,
    });
    const authPost = await handleRequest(
      new Request(`${ORIGIN}/oauth/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: okForm.toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(authPost.status, 302);
    const location = new URL(authPost.headers.get("Location")!);
    assert.equal(location.searchParams.get("state"), "xyz");
    const code = location.searchParams.get("code")!;
    assert.ok(code);

    // 5. Wrong PKCE code_verifier is rejected
    const badTokenRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_verifier: "wrong-verifier",
        }).toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(badTokenRes.status, 400);

    // 6. Valid PKCE exchange returns access_token & refresh_token
    const tokenRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }).toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(tokenRes.status, 200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
    };
    assert.equal(tokens.token_type, "Bearer");
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token);

    // 7. Replaying the same authorization code is rejected
    const replayRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }).toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(replayRes.status, 400);

    // 8. Access token authenticates POST /mcp
    const mcpRes = await handleRequest(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${tokens.access_token}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      OAUTH_ENV
    );
    assert.equal(mcpRes.status, 200);

    // 9. Refresh token mints a new access token
    const refreshRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
          client_id: clientId,
        }).toString(),
      }),
      OAUTH_ENV
    );
    assert.equal(refreshRes.status, 200);
    const refreshed = (await refreshRes.json()) as { access_token: string };
    assert.ok(refreshed.access_token);
  });
});
