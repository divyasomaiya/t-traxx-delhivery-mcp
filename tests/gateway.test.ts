import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildTokenUrl, loadConfig } from "../src/config.ts";
import { handleRequest } from "../src/index.ts";
import { TokenManager } from "../src/token-manager.ts";
import { evaluateToolPolicy } from "../src/tool-policy.ts";
import type { Env } from "../src/types.ts";
import { parseSseOrJson } from "../src/upstream-client.ts";

const TEST_ENV: Env = {
  D1_AUTH_URL: "https://ucp-auth.delhivery.com/holyknight",
  D1_MCP_URL: "https://mcp-client.delhivery.com/mcp",
  D1_REALM: "test-realm",
  D1_CLIENT_ID: "test-client-id",
  D1_CLIENT_SECRET: "super-secret-value-do-not-leak",
  D1_CLIENT_CMS: "cms::client::test-uuid",
  D1_USER_EMAIL: "--",
  GATEWAY_API_KEY: "test-gateway-key-123",
};

function makeMcpRequest(
  body: unknown,
  headers: Record<string, string> = {}
): Request {
  return new Request("https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

describe("config & token URL construction", () => {
  it("constructs exact d1-mcp-mint v1.0.7 OpenID Connect token URL", () => {
    assert.equal(
      buildTokenUrl("https://ucp-auth.delhivery.com/holyknight/", "my-realm"),
      "https://ucp-auth.delhivery.com/holyknight/realms/my-realm/protocol/openid-connect/token"
    );
  });

  it("rejects non-HTTPS auth URL", () => {
    assert.throws(() => buildTokenUrl("http://insecure.example.com", "r"), /HTTPS/);
  });

  it("rejects missing required secrets", () => {
    assert.throws(
      () => loadConfig({ D1_AUTH_URL: TEST_ENV.D1_AUTH_URL, D1_MCP_URL: TEST_ENV.D1_MCP_URL }),
      /missing required secrets/
    );
  });
});

describe("TokenManager caching, expiry & auth failures", () => {
  it("caches tokens and refreshes 30s before expiry", async () => {
    let clock = 1_000_000;
    let calls = 0;

    const fakeFetch: typeof fetch = async (url, init) => {
      calls++;
      assert.equal(
        String(url),
        "https://ucp-auth.delhivery.com/holyknight/realms/test-realm/protocol/openid-connect/token"
      );
      assert.equal(init?.method, "POST");
      const params = new URLSearchParams(String(init?.body));
      assert.equal(params.get("grant_type"), "client_credentials");
      assert.equal(params.get("client_id"), "test-client-id");
      assert.equal(params.get("client_secret"), "super-secret-value-do-not-leak");

      return new Response(JSON.stringify({ access_token: `tok-${calls}`, expires_in: 300 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const tm = new TokenManager({
      tokenUrl: buildTokenUrl(TEST_ENV.D1_AUTH_URL, TEST_ENV.D1_REALM!),
      clientId: TEST_ENV.D1_CLIENT_ID!,
      clientSecret: TEST_ENV.D1_CLIENT_SECRET!,
      fetchImpl: fakeFetch,
      now: () => clock,
      sleep: async () => {},
    });

    assert.equal(await tm.getToken(), "tok-1");
    clock += 200_000; // still > 30s before expiry
    assert.equal(await tm.getToken(), "tok-1");
    assert.equal(calls, 1);

    clock += 71_000; // within 30s refresh buffer
    assert.equal(await tm.getToken(), "tok-2");
    assert.equal(calls, 2);
  });

  it("retries 3 times on HTTP 401 and returns sanitized error without leaking secret", async () => {
    let calls = 0;
    const fakeFetch: typeof fetch = async () => {
      calls++;
      return new Response("invalid_client: bad secret", { status: 401 });
    };

    const tm = new TokenManager({
      tokenUrl: buildTokenUrl(TEST_ENV.D1_AUTH_URL, TEST_ENV.D1_REALM!),
      clientId: TEST_ENV.D1_CLIENT_ID!,
      clientSecret: TEST_ENV.D1_CLIENT_SECRET!,
      fetchImpl: fakeFetch,
      sleep: async () => {},
    });

    await assert.rejects(
      () => tm.getToken(),
      (err: Error) => {
        assert.match(err.message, /3 attempts/);
        assert.match(err.message, /HTTP 401/);
        assert.doesNotMatch(err.message, /super-secret-value-do-not-leak/);
        return true;
      }
    );
    assert.equal(calls, 3);
  });
});

describe("read-only tool policy", () => {
  it("allows verified read-only operations", () => {
    const allowed = [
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
    ];
    for (const tool of allowed) {
      assert.equal(evaluateToolPolicy(tool).allowed, true, `Expected ${tool} to be allowed`);
    }
  });

  it("blocks cancellations, bookings, NDR mutations, and financial transactions", () => {
    const blocked = [
      "cancel_shipment",
      "shipment_cancel",
      "create_shipment",
      "book_order",
      "manifest_create",
      "ndr_reattempt",
      "update_ndr",
      "initiate_rto",
      "wallet_recharge",
      "process_payment",
      "issue_refund",
      "debit_wallet",
      "schedule_pickup",
      "raise_ticket",
      "close_ticket",
      "unknown_random_tool",
    ];
    for (const tool of blocked) {
      assert.equal(evaluateToolPolicy(tool).allowed, false, `Expected ${tool} to be blocked`);
    }
  });
});

describe("SSE & JSON parser", () => {
  it("parses SSE data line", () => {
    const parsed = parseSseOrJson('event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n');
    assert.deepEqual(parsed.result, { ok: true });
  });

  it("falls back to plain JSON", () => {
    const parsed = parseSseOrJson('{"jsonrpc":"2.0","id":1,"result":{"plain":true}}');
    assert.deepEqual(parsed.result, { plain: true });
  });
});

describe("Worker HTTP & security enforcement", () => {
  it("serves /health without leaking secret values", async () => {
    const res = await handleRequest(
      new Request("https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/health"),
      TEST_ENV
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.service, "t-traxx-delhivery-mcp");
    assert.equal(body.mode, "read-only");
    assert.equal(body.ready, true);
    assert.doesNotMatch(JSON.stringify(body), /super-secret-value-do-not-leak/);
  });

  it("rejects unauthorized requests (missing or wrong API key)", async () => {
    const missing = await handleRequest(
      makeMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      TEST_ENV
    );
    assert.equal(missing.status, 401);

    const wrong = await handleRequest(
      makeMcpRequest(
        { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
        { Authorization: "Bearer wrong-key" }
      ),
      TEST_ENV
    );
    assert.equal(wrong.status, 401);
  });

  it("filters upstream tools/list to read-only only and blocks restricted tools/call", async () => {
    const fakeFetch: typeof fetch = async (url) => {
      if (String(url).includes("/protocol/openid-connect/token")) {
        return new Response(JSON.stringify({ access_token: "minted-tok", expires_in: 300 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        'data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_wallet_balance","description":"Read wallet"},{"name":"cancel_shipment","description":"Cancel"},{"name":"wallet_recharge","description":"Recharge"},{"name":"track_shipment","description":"Track"}]}}\n',
        { status: 200, headers: { "Content-Type": "text/event-stream" } }
      );
    };

    const listRes = await handleRequest(
      makeMcpRequest(
        { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
        { Authorization: `Bearer ${TEST_ENV.GATEWAY_API_KEY}` }
      ),
      TEST_ENV,
      fakeFetch
    );
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    assert.deepEqual(
      listBody.result.tools.map((t) => t.name),
      ["get_wallet_balance", "track_shipment"]
    );

    const blockedRes = await handleRequest(
      makeMcpRequest(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "cancel_shipment", arguments: { waybill: "WB123" } },
        },
        { Authorization: `Bearer ${TEST_ENV.GATEWAY_API_KEY}` }
      ),
      TEST_ENV,
      fakeFetch
    );
    assert.equal(blockedRes.status, 403);
    const blockedBody = (await blockedRes.json()) as { error: { code: number; message: string } };
    assert.equal(blockedBody.error.code, -32003);
  });
});
