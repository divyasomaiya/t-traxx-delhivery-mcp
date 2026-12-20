import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { handleMcpRequest } from "../src/mcp-handler.ts";
import {
  CONFIRMATION_ARG_KEY,
  issueConfirmationToken,
  resetMutationGuardState,
  verifyAndConsumeConfirmation,
} from "../src/mutation-guard.ts";
import {
  ALL_OFFICIAL_TOOLS,
  classifyTool,
  CORE_READ_ONLY_TOOLS,
  evaluateToolPolicy,
  EXPANDED_READ_ONLY_TOOLS,
  OFFICIAL_MUTATION_TOOLS,
  VERIFIED_READ_ONLY_TOOLS,
} from "../src/tool-policy.ts";
import type { Env } from "../src/types.ts";

const TEST_ENV: Env = {
  D1_AUTH_URL: "https://ucp-auth.delhivery.com/holyknight",
  D1_MCP_URL: "https://mcp-client.delhivery.com/mcp",
  D1_REALM: "test-realm",
  D1_CLIENT_ID: "test-client-id",
  D1_CLIENT_SECRET: "test-client-secret",
  D1_CLIENT_CMS: "cms::client::test-uuid",
  GATEWAY_API_KEY: "test-gateway-key",
  OWNER_APPROVAL_KEY: "test-owner-approval-secret",
};

const ALL_22_NAMES = [
  // Original 5 read-only
  "get-wallet-details",
  "list-client-mappings",
  "lrn-shipment-search",
  "get-shipment-details-by-awb",
  "get-awb-transit-history",
  // Additional 12 read/calculation
  "list-channels",
  "list-exceptions",
  "list-starfleet-orders",
  "bulk-rate-calculator",
  "list-pickup-requests",
  "get-pickup-request-details",
  "list-pickup-locations",
  "shipment-search",
  "get-sale-order",
  "list-sale-orders-es",
  "list-client-tickets",
  "get-ticket-details",
  // 5 operational mutation tools
  "create-sale-order-b2c",
  "manifest-order-b2c",
  "edit-pickup-add-awbs",
  "create-pickup-request",
  "update-exceptions",
];

function createMockFetch(capturedCalls: Array<{ name: string; arguments: Record<string, unknown> }>): typeof fetch {
  return async (url, init) => {
    if (String(url).includes("/protocol/openid-connect/token")) {
      return new Response(JSON.stringify({ access_token: "mock-token", expires_in: 300 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    const body = JSON.parse(String(init?.body ?? "{}")) as {
      method: string;
      params?: { name?: string; arguments?: Record<string, unknown> };
    };

    if (body.method === "tools/list") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            tools: [
              ...ALL_22_NAMES.map((name) => ({
                name,
                description: `Mock fixture for ${name}`,
                inputSchema: { type: "object", properties: {} },
              })),
              { name: "cancel-shipment", description: "Should remain blocked" },
              { name: "unknown-tool", description: "Should remain blocked" },
            ],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (body.method === "tools/call" && body.params?.name) {
      capturedCalls.push({
        name: body.params.name,
        arguments: body.params.arguments ?? {},
      });
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            content: [{ type: "text", text: `MOCK_OK:${body.params.name}` }],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "Unknown method" } }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
}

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

describe("V1.3 full 22 official tools & mutation guard", () => {
  beforeEach(() => {
    resetMutationGuardState();
  });

  it("classifies all 22 official tools accurately (5 core + 12 expanded + 5 mutations)", () => {
    assert.equal(CORE_READ_ONLY_TOOLS.size, 5);
    assert.equal(EXPANDED_READ_ONLY_TOOLS.size, 12);
    assert.equal(VERIFIED_READ_ONLY_TOOLS.size, 17);
    assert.equal(OFFICIAL_MUTATION_TOOLS.size, 5);
    assert.equal(ALL_OFFICIAL_TOOLS.size, 22);

    for (const name of CORE_READ_ONLY_TOOLS) {
      assert.equal(evaluateToolPolicy(name).allowed, true, `Core tool ${name} should be allowed`);
      assert.equal(classifyTool(name).classification, "read_only");
    }

    for (const name of EXPANDED_READ_ONLY_TOOLS) {
      assert.equal(evaluateToolPolicy(name).allowed, true, `Expanded tool ${name} should be allowed`);
      assert.equal(classifyTool(name).classification, "read_only");
    }

    for (const name of OFFICIAL_MUTATION_TOOLS) {
      assert.equal(evaluateToolPolicy(name).allowed, false, `Mutation tool ${name} must fail strict read-only policy`);
      const info = classifyTool(name);
      assert.equal(info.classification, "mutation");
      assert.equal(info.requiresConfirmation, true);
    }

    assert.equal(classifyTool("cancel-shipment").classification, "blocked");
    assert.equal(classifyTool("unknown-tool").classification, "unknown");
  });

  it("exposes all 22 official tools via tools/list and tags mutations", async () => {
    const mockFetch = createMockFetch([]);
    const res = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      TEST_ENV,
      mockFetch
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { result: { tools: Array<{ name: string; description: string }> } };
    assert.equal(body.result.tools.length, 22);

    const mutationTools = body.result.tools.filter((t) => OFFICIAL_MUTATION_TOOLS.has(t.name));
    assert.equal(mutationTools.length, 5);
    for (const tool of mutationTools) {
      assert.match(tool.description, /\[REQUIRES OWNER CONFIRMATION\]/);
    }
    assert.ok(!body.result.tools.some((t) => t.name === "cancel-shipment"));
    assert.ok(!body.result.tools.some((t) => t.name === "unknown-tool"));
  });

  it("allows all 17 read-only/calculation tools via mocked upstream calls", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const mockFetch = createMockFetch(captured);

    for (const name of VERIFIED_READ_ONLY_TOOLS) {
      const res = await handleMcpRequest(
        mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }),
        TEST_ENV,
        mockFetch
      );
      assert.equal(res.status, 200);
      const body = (await res.json()) as { result?: { content: Array<{ text: string }> } };
      assert.equal(body.result?.content[0].text, `MOCK_OK:${name}`);
    }
    assert.equal(captured.length, 17);
  });

  it("blocks all 5 mutations without explicit owner confirmation", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const mockFetch = createMockFetch(captured);

    for (const name of OFFICIAL_MUTATION_TOOLS) {
      const res = await handleMcpRequest(
        mcpPost({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name, arguments: { test_only: true } },
        }),
        TEST_ENV,
        mockFetch
      );
      const body = (await res.json()) as { error?: { code: number; message: string } };
      assert.ok(body.error, `Expected error for unconfirmed mutation ${name}`);
      assert.match(body.error.message, /owner confirmation/i);
    }
    assert.equal(captured.length, 0);
  });

  it("enforces signature binding, expiration, replay protection, and duplicate prevention", async () => {
    const args = { order_id: "TEST-001", dry_run: true };
    const now = 1_700_000_000_000;

    // Issue valid token
    const issued = await issueConfirmationToken(TEST_ENV, "create-sale-order-b2c", args, now, 60_000);

    // 1. Tampered arguments rejected
    const tampered = await verifyAndConsumeConfirmation(
      TEST_ENV,
      "create-sale-order-b2c",
      { order_id: "TEST-002", dry_run: true },
      issued.confirmationToken,
      "req-tamper",
      now + 1000
    );
    assert.equal(tampered.valid, false);
    assert.match(tampered.reason ?? "", /does not match/i);

    // 2. Expired token rejected
    const expired = await verifyAndConsumeConfirmation(
      TEST_ENV,
      "create-sale-order-b2c",
      args,
      issued.confirmationToken,
      "req-expired",
      now + 120_000
    );
    assert.equal(expired.valid, false);
    assert.match(expired.reason ?? "", /expired/i);

    // 3. Valid token accepted once
    const ok = await verifyAndConsumeConfirmation(
      TEST_ENV,
      "create-sale-order-b2c",
      args,
      issued.confirmationToken,
      "req-ok",
      now + 1000
    );
    assert.equal(ok.valid, true);

    // 4. Replay of same token blocked
    const replay = await verifyAndConsumeConfirmation(
      TEST_ENV,
      "create-sale-order-b2c",
      args,
      issued.confirmationToken,
      "req-replay",
      now + 2000
    );
    assert.equal(replay.valid, false);
    assert.match(replay.reason ?? "", /replay/i);

    // 5. New token with identical args within dedup window blocked
    const issued2 = await issueConfirmationToken(TEST_ENV, "create-sale-order-b2c", args, now + 3000, 60_000);
    const dup = await verifyAndConsumeConfirmation(
      TEST_ENV,
      "create-sale-order-b2c",
      args,
      issued2.confirmationToken,
      "req-dup",
      now + 4000
    );
    assert.equal(dup.valid, false);
    assert.match(dup.reason ?? "", /duplicate/i);
  });

  it("strips _owner_confirmation before forwarding mocked mutation to upstream", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const mockFetch = createMockFetch(captured);
    const args = { awb: "MOCK-AWB-123" };
    const issued = await issueConfirmationToken(TEST_ENV, "edit-pickup-add-awbs", args);

    const res = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "edit-pickup-add-awbs",
          arguments: { ...args, [CONFIRMATION_ARG_KEY]: issued.confirmationToken },
        },
      }),
      TEST_ENV,
      mockFetch
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { result?: { content: Array<{ text: string }> } };
    assert.equal(body.result?.content[0].text, "MOCK_OK:edit-pickup-add-awbs");
    assert.equal(captured.length, 1);
    assert.deepEqual(captured[0].arguments, { awb: "MOCK-AWB-123" });
    assert.equal(CONFIRMATION_ARG_KEY in captured[0].arguments, false);
  });
});
