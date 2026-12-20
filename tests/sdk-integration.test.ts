import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { handleMcpRequest } from "../src/mcp-handler.ts";
import { evaluateToolPolicy, VERIFIED_READ_ONLY_TOOLS } from "../src/tool-policy.ts";
import type { Env } from "../src/types.ts";

const TEST_ENV: Env = {
  D1_AUTH_URL: "https://ucp-auth.delhivery.com/holyknight",
  D1_MCP_URL: "https://mcp-client.delhivery.com/mcp",
  D1_REALM: "test-realm",
  D1_CLIENT_ID: "test-client-id",
  D1_CLIENT_SECRET: "test-client-secret",
  D1_CLIENT_CMS: "cms::client::test-uuid",
  GATEWAY_API_KEY: "test-gateway-key",
  OWNER_APPROVAL_KEY: "owner-passphrase",
};

const fakeUpstreamFetch: typeof fetch = async (url, init) => {
  if (String(url).includes("/protocol/openid-connect/token")) {
    return new Response(JSON.stringify({ access_token: "tok-1", expires_in: 300 }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }

  const body = JSON.parse(String(init?.body ?? "{}")) as {
    method: string;
    params?: { name?: string };
  };

  if (body.method === "tools/list") {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: {
          tools: [
            { name: "get-wallet-details", description: "Get wallet details" },
            { name: "list-client-mappings", description: "List mappings" },
            { name: "lrn-shipment-search", description: "Search LRN" },
            { name: "get-shipment-details-by-awb", description: "Get AWB details" },
            { name: "get-awb-transit-history", description: "Get transit history" },
            { name: "cancel-shipment", description: "Blocked mutation" },
            { name: "get_wallet_balance", description: "Removed placeholder" },
          ],
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  }

  if (body.method === "tools/call" && body.params?.name === "get-wallet-details") {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: {
          content: [{ type: "text", text: "Wallet balance: INR 338.35" }],
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  }

  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "Unknown" } }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};

function mcpPost(payload: unknown): Request {
  return new Request("https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(payload),
  });
}

describe("V1.2 Official MCP SDK Streamable HTTP integration", () => {
  it("exposes all 17 verified read-only tools and blocks placeholders/unknowns", () => {
    assert.equal(VERIFIED_READ_ONLY_TOOLS.size, 17);
    assert.equal(evaluateToolPolicy("get-wallet-details").allowed, true);
    assert.equal(evaluateToolPolicy("list-channels").allowed, true);
    assert.equal(evaluateToolPolicy("bulk-rate-calculator").allowed, true);
    assert.equal(evaluateToolPolicy("get_wallet_balance").allowed, false);
    assert.equal(evaluateToolPolicy("cancel-shipment").allowed, false);
    assert.equal(evaluateToolPolicy("create-sale-order-b2c").allowed, false);
  });

  it("handles initialize, tools/list, allowed tools/call, and blocks mutations", async () => {
    // 1. initialize
    const initRes = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "test-mcp-client", version: "1.0.0" },
        },
      }),
      TEST_ENV,
      fakeUpstreamFetch
    );
    assert.equal(initRes.status, 200);
    const initBody = (await initRes.json()) as { result: { serverInfo: { name: string; version: string } } };
    assert.equal(initBody.result.serverInfo.name, "t-traxx-delhivery-mcp");
    assert.equal(initBody.result.serverInfo.version, "1.3.0");

    // 2. tools/list
    const listRes = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      TEST_ENV,
      fakeUpstreamFetch
    );
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    assert.equal(listBody.result.tools.length, 5);
    assert.ok(!listBody.result.tools.some((t) => t.name === "cancel-shipment"));
    assert.ok(!listBody.result.tools.some((t) => t.name === "get_wallet_balance"));

    // 3. tools/call allowed (get-wallet-details)
    const callRes = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "get-wallet-details", arguments: {} },
      }),
      TEST_ENV,
      fakeUpstreamFetch
    );
    assert.equal(callRes.status, 200);
    const callBody = (await callRes.json()) as { result: { content: Array<{ text: string }> } };
    assert.match(callBody.result.content[0].text, /338\.35/);

    // 4. tools/call blocked mutation
    const blockedRes = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "cancel-shipment", arguments: {} },
      }),
      TEST_ENV,
      fakeUpstreamFetch
    );
    const blockedBody = (await blockedRes.json()) as { error?: { code: number; message: string } };
    assert.ok(blockedBody.error, "Expected JSON-RPC error for blocked mutation tool");
  });
});
