import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { handleRequest } from "../src/index.ts";
import {
  computePkceChallenge,
  isAllowedRedirectUri,
  isValidPkceVerifier,
  signPayload,
  verifyOAuthAccessToken,
} from "../src/oauth.ts";
import { evaluateToolPolicy } from "../src/tool-policy.ts";
import type { D1DatabaseLike, Env } from "../src/types.ts";

const ORIGIN = "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev";
const SIGNING_SECRET = "unit-test-hmac-signing-secret-32-chars";
const OWNER_KEY = "owner-passphrase-for-tests";

/**
 * Real SQLite adapter implementing the Cloudflare D1 `prepare().bind().run()`
 * interface with the exact `oauth_consumed` schema used in production.
 */
function createSqliteD1(): D1DatabaseLike {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE IF NOT EXISTS oauth_consumed (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS oauth_consumed_exp ON oauth_consumed(expires_at);
  `);

  return {
    prepare(query: string) {
      let bound: unknown[] = [];
      return {
        bind(...values: unknown[]) {
          bound = values;
          return this;
        },
        async run() {
          const stmt = db.prepare(query);
          const info = stmt.run(...(bound as Array<string | number | null>));
          return {
            success: true,
            meta: { changes: Number(info.changes ?? 0) },
          };
        },
      };
    },
  };
}

function makeEnv(oauthState?: D1DatabaseLike): Env {
  return {
    D1_AUTH_URL: "https://ucp-auth.delhivery.com/holyknight",
    D1_MCP_URL: "https://mcp-client.delhivery.com/mcp",
    D1_REALM: "test-realm",
    D1_CLIENT_ID: "test-client-id",
    D1_CLIENT_SECRET: "test-client-secret",
    D1_CLIENT_CMS: "cms::client::test-uuid",
    GATEWAY_API_KEY: "test-gateway-key-123",
    OAUTH_SIGNING_SECRET: SIGNING_SECRET,
    OWNER_APPROVAL_KEY: OWNER_KEY,
    OAUTH_STATE: oauthState,
  };
}

async function issueClientAndCode(
  env: Env,
  redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect"
): Promise<{ clientId: string; code: string; verifier: string; redirectUri: string }> {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = await computePkceChallenge(verifier);

  const regRes = await handleRequest(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "ChatGPT Connector", redirect_uris: [redirectUri] }),
    }),
    env
  );
  assert.equal(regRes.status, 201);
  const { client_id: clientId } = (await regRes.json()) as { client_id: string };

  const okForm = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    state: "xyz",
    resource: `${ORIGIN}/mcp`,
    code_challenge: challenge,
    code_challenge_method: "S256",
    owner_key: OWNER_KEY,
  });
  const authPost = await handleRequest(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: okForm.toString(),
    }),
    env
  );
  assert.equal(authPost.status, 302);
  const location = new URL(authPost.headers.get("Location")!);
  return { clientId, code: location.searchParams.get("code")!, verifier, redirectUri };
}

describe("OAuth 2.1 discovery & validation", () => {
  it("serves RFC 9728 & RFC 8414 metadata advertising only implemented auth methods", async () => {
    const env = makeEnv(createSqliteD1());
    const pr = await handleRequest(new Request(`${ORIGIN}/.well-known/oauth-protected-resource`), env);
    assert.equal(pr.status, 200);
    const prBody = (await pr.json()) as Record<string, unknown>;
    assert.equal(prBody.resource, `${ORIGIN}/mcp`);
    assert.deepEqual(prBody.authorization_servers, [ORIGIN]);

    const as = await handleRequest(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`), env);
    assert.equal(as.status, 200);
    const asBody = (await as.json()) as Record<string, unknown>;
    assert.deepEqual(asBody.code_challenge_methods_supported, ["S256"]);
    assert.deepEqual(asBody.token_endpoint_auth_methods_supported, ["none"]);
  });

  it("returns WWW-Authenticate resource_metadata header on unauthenticated /mcp", async () => {
    const res = await handleRequest(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      makeEnv(createSqliteD1())
    );
    assert.equal(res.status, 401);
    assert.match(res.headers.get("WWW-Authenticate") ?? "", /oauth-protected-resource/);
  });

  it("validates redirect_uris and PKCE verifier format strictly", () => {
    assert.equal(isAllowedRedirectUri("https://chatgpt.com/aip/callback"), true);
    assert.equal(isAllowedRedirectUri("http://localhost:3000/cb"), true);
    assert.equal(isAllowedRedirectUri("http://evil.example.com/cb"), false);
    assert.equal(isAllowedRedirectUri("javascript:alert(1)"), false);

    assert.equal(isValidPkceVerifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), true);
    assert.equal(isValidPkceVerifier("too-short"), false);
    assert.equal(isValidPkceVerifier("invalid spaces!".repeat(5)), false);
  });
});

describe("OAuth 2.1 D1 atomic replay protection & fail-closed behavior", () => {
  it("fails closed (503) when OAUTH_STATE D1 binding is missing", async () => {
    const envWithoutDb = makeEnv(undefined);
    const health = await handleRequest(new Request(`${ORIGIN}/health`), envWithoutDb);
    const healthBody = (await health.json()) as { oauth_enabled: boolean; oauth_state_bound: boolean };
    assert.equal(healthBody.oauth_enabled, false);
    assert.equal(healthBody.oauth_state_bound, false);

    const tokenRes = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code" }).toString(),
      }),
      envWithoutDb
    );
    assert.equal(tokenRes.status, 503);
  });

  it("fails closed (503) with sanitized error when D1 throws", async () => {
    const brokenDb: D1DatabaseLike = {
      prepare() {
        return {
          bind() {
            return this;
          },
          async run() {
            throw new Error("internal SQL failure secret-detail");
          },
        };
      },
    };
    const env = makeEnv(brokenDb);
    const { clientId, code, verifier, redirectUri } = await issueClientAndCode(env);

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
      env
    );
    assert.equal(tokenRes.status, 503);
    assert.doesNotMatch(await tokenRes.text(), /secret-detail/);
  });

  it("allows exactly ONE concurrent authorization-code exchange and blocks replay", async () => {
    const db = createSqliteD1();
    const envA = makeEnv(db);
    const envB = makeEnv(db); // separate instance sharing same D1
    const { clientId, code, verifier, redirectUri } = await issueClientAndCode(envA);

    const exchange = (targetEnv: Env) =>
      handleRequest(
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
        targetEnv
      );

    const [r1, r2] = await Promise.all([exchange(envA), exchange(envB)]);
    const statuses = [r1.status, r2.status].sort();
    assert.deepEqual(statuses, [200, 400]);

    const winner = r1.status === 200 ? r1 : r2;
    const tokens = (await winner.json()) as { access_token: string; refresh_token: string };

    // Refresh token requires client_id binding
    const missingClient = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
        }).toString(),
      }),
      envA
    );
    assert.equal(missingClient.status, 400);

    // Refresh token single-use: first succeeds, replay fails
    const ref1 = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
          client_id: clientId,
        }).toString(),
      }),
      envA
    );
    assert.equal(ref1.status, 200);

    const ref2 = await handleRequest(
      new Request(`${ORIGIN}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
          client_id: clientId,
        }).toString(),
      }),
      envB
    );
    assert.equal(ref2.status, 400);

    // Wrong audience token is rejected by verifyOAuthAccessToken
    const wrongAudToken = await signPayload(
      {
        typ: "access",
        client_id: clientId,
        aud: "https://other.example.com/mcp",
        scope: "mcp:read",
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      SIGNING_SECRET
    );
    assert.equal(await verifyOAuthAccessToken(wrongAudToken, SIGNING_SECRET, `${ORIGIN}/mcp`), false);
    assert.equal(await verifyOAuthAccessToken(tokens.access_token, SIGNING_SECRET, `${ORIGIN}/mcp`), true);
  });

  it("blocks mutation tool names containing underscores and unverified tool names", () => {
    const blocked = [
      "shipment_cancel_now",
      "order_booking_v2",
      "ndr_reattempt_action",
      "wallet_recharge_upi",
      "ticket_close_all",
      "custom_unverified_read_tool",
    ];
    for (const tool of blocked) {
      assert.equal(evaluateToolPolicy(tool).allowed, false, `Expected ${tool} to be blocked`);
    }

    const verifiedReal = [
      "get-wallet-details",
      "list-client-mappings",
      "lrn-shipment-search",
      "get-shipment-details-by-awb",
      "get-awb-transit-history",
    ];
    for (const tool of verifiedReal) {
      assert.equal(evaluateToolPolicy(tool).allowed, true, `Expected ${tool} to be allowed`);
    }
  });
});
