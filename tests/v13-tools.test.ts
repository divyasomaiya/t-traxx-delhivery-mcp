import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { handleMcpRequest } from "../src/mcp-handler.ts";
import {
  APPROVAL_ID_ARG_KEY,
  approveMutationRequest,
  CONFIRMATION_ARG_KEY,
  createApprovalRequest,
  denyMutationRequest,
  getApprovalRequest,
  issueConfirmationToken,
  resetMutationGuardState,
  validateMutationArgs,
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
  "get-wallet-details",
  "list-client-mappings",
  "lrn-shipment-search",
  "get-shipment-details-by-awb",
  "get-awb-transit-history",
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
  "create-sale-order-b2c",
  "manifest-order-b2c",
  "edit-pickup-add-awbs",
  "create-pickup-request",
  "update-exceptions",
];

function createMockFetch(
  capturedCalls: Array<{ name: string; arguments: Record<string, unknown> }>,
  options?: { failTool?: string }
): typeof fetch {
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
                inputSchema: {
                  type: "object",
                  properties: name === "create-sale-order-b2c" ? { order_id: { type: "string" } } : {},
                  ...(name === "create-sale-order-b2c" ? { required: ["order_id"] } : {}),
                },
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
      if (options?.failTool === body.params.name) {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "Upstream error" } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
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

describe("V1.3 production-readiness: 22 tools, approval lifecycle & guards", () => {
  beforeEach(() => {
    resetMutationGuardState();
  });

  it("classifies all 22 official tools accurately (5 core + 12 expanded + 5 mutations)", () => {
    assert.equal(CORE_READ_ONLY_TOOLS.size, 5);
    assert.equal(EXPANDED_READ_ONLY_TOOLS.size, 12);
    assert.equal(VERIFIED_READ_ONLY_TOOLS.size, 17);
    assert.equal(OFFICIAL_MUTATION_TOOLS.size, 5);
    assert.equal(ALL_OFFICIAL_TOOLS.size, 22);

    for (const name of VERIFIED_READ_ONLY_TOOLS) {
      assert.equal(evaluateToolPolicy(name).allowed, true);
      assert.equal(classifyTool(name).classification, "read_only");
    }
    for (const name of OFFICIAL_MUTATION_TOOLS) {
      assert.equal(evaluateToolPolicy(name).allowed, false);
      assert.equal(classifyTool(name).classification, "mutation");
    }
  });

  it("exposes mutation confirmation schema fields while preserving upstream properties", async () => {
    const res = await handleMcpRequest(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      TEST_ENV,
      createMockFetch([])
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      result: { tools: Array<{ name: string; description: string; inputSchema: { properties: Record<string, unknown>; required?: string[] } }> };
    };
    assert.equal(body.result.tools.length, 22);

    const createOrder = body.result.tools.find((t) => t.name === "create-sale-order-b2c");
    assert.ok(createOrder);
    assert.match(createOrder.description, /\[REQUIRES OWNER CONFIRMATION\]/);
    assert.ok("order_id" in createOrder.inputSchema.properties);
    assert.ok(APPROVAL_ID_ARG_KEY in createOrder.inputSchema.properties);
    assert.ok(CONFIRMATION_ARG_KEY in createOrder.inputSchema.properties);
    assert.deepEqual(createOrder.inputSchema.required, ["order_id"]);
  });

  it("prevents read-only OAuth grants (mcp:read only) from invoking mutation tools", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const res = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create-sale-order-b2c", arguments: { order_id: "ORD-1" } },
      }),
      TEST_ENV,
      createMockFetch(captured),
      { grantedScopes: ["mcp:read"] }
    );
    const body = (await res.json()) as { error?: { message: string } };
    assert.ok(body.error);
    assert.match(body.error.message, /read-only/i);
    assert.equal(captured.length, 0);
  });

  it("validates required upstream arguments before approval creation", async () => {
    const check = validateMutationArgs(
      "create-sale-order-b2c",
      {},
      { type: "object", required: ["order_id"] }
    );
    assert.equal(check.valid, false);
    assert.match(check.reason ?? "", /order_id/);
  });

  it("supports complete owner approval lifecycle (create -> unauthorized -> approve -> execute -> replay blocked)", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const mockFetch = createMockFetch(captured);
    const args = { order_id: "MOCK-ORDER-101" };

    // 1. Initial call without approval creates a pending request and returns approval URL
    const req1 = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create-sale-order-b2c", arguments: args },
      }),
      TEST_ENV,
      mockFetch,
      { grantedScopes: ["mcp:read", "mcp:write"] }
    );
    const body1 = (await req1.json()) as { error?: { message: string } };
    assert.ok(body1.error);
    const match = body1.error.message.match(/"_approval_id":\s*"([^"]+)"/);
    assert.ok(match, "Expected approval_id in response");
    const approvalId = match[1];
    assert.match(body1.error.message, /\/approve-mutation\?id=/);

    // 2. Unauthorized approval attempt rejected
    const unauth = await approveMutationRequest(TEST_ENV, approvalId, "wrong-passphrase");
    assert.equal(unauth.ok, false);
    assert.equal(unauth.status, 403);

    // 3. Owner approves in browser UI
    const approved = await approveMutationRequest(TEST_ENV, approvalId, TEST_ENV.OWNER_APPROVAL_KEY!);
    assert.equal(approved.ok, true);

    // 4. Modified arguments rejected even with valid approval_id
    const tampered = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "create-sale-order-b2c",
          arguments: { order_id: "TAMPERED-999", [APPROVAL_ID_ARG_KEY]: approvalId },
        },
      }),
      TEST_ENV,
      mockFetch,
      { grantedScopes: ["mcp:read", "mcp:write"] }
    );
    const tamperedBody = (await tampered.json()) as { error?: { message: string } };
    assert.ok(tamperedBody.error);
    assert.match(tamperedBody.error.message, /do not match/i);

    // 5. Execution with exact args succeeds and strips internal metadata
    const execRes = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "create-sale-order-b2c",
          arguments: { ...args, [APPROVAL_ID_ARG_KEY]: approvalId },
        },
      }),
      TEST_ENV,
      mockFetch,
      { grantedScopes: ["mcp:read", "mcp:write"] }
    );
    const execBody = (await execRes.json()) as { result?: { content: Array<{ text: string }> } };
    assert.equal(execBody.result?.content[0].text, "MOCK_OK:create-sale-order-b2c");
    assert.equal(captured.length, 1);
    assert.deepEqual(captured[0].arguments, args);
    assert.equal((await getApprovalRequest(TEST_ENV, approvalId))?.status, "completed");

    // 6. Replay with same approval_id blocked
    const replayRes = await handleMcpRequest(
      mcpPost({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "create-sale-order-b2c",
          arguments: { ...args, [APPROVAL_ID_ARG_KEY]: approvalId },
        },
      }),
      TEST_ENV,
      mockFetch,
      { grantedScopes: ["mcp:read", "mcp:write"] }
    );
    const replayBody = (await replayRes.json()) as { error?: { message: string } };
    assert.ok(replayBody.error);
    assert.equal(captured.length, 1);
  });

  it("handles denied and expired approvals and concurrent consumption safely", async () => {
    const now = 1_700_000_000_000;
    const args = { awb: "MOCK-123" };

    // Denied
    const created1 = await createApprovalRequest(TEST_ENV, "edit-pickup-add-awbs", args, "r1", "https://example.com", now);
    const denied = await denyMutationRequest(TEST_ENV, created1.approvalId, TEST_ENV.OWNER_APPROVAL_KEY!, now + 100);
    assert.equal(denied.ok, true);
    assert.equal((await getApprovalRequest(TEST_ENV, created1.approvalId))?.status, "denied");

    // Expired
    const created2 = await createApprovalRequest(TEST_ENV, "edit-pickup-add-awbs", args, "r2", "https://example.com", now, 1000);
    const expired = await approveMutationRequest(TEST_ENV, created2.approvalId, TEST_ENV.OWNER_APPROVAL_KEY!, now + 5000);
    assert.equal(expired.ok, false);
    assert.equal(expired.status, 410);

    // Concurrent consumption: only ONE succeeds
    const issued = await issueConfirmationToken(TEST_ENV, "manifest-order-b2c", args, now, 60_000);
    const [a, b] = await Promise.all([
      verifyAndConsumeConfirmation(TEST_ENV, "manifest-order-b2c", args, issued.confirmationToken, "c1", now + 100),
      verifyAndConsumeConfirmation(TEST_ENV, "manifest-order-b2c", args, issued.confirmationToken, "c2", now + 100),
    ]);
    assert.equal([a.valid, b.valid].filter(Boolean).length, 1);
  });

  it("records failed_ambiguous on upstream mutation error and executes all 5 mutations safely (mocked)", async () => {
    const captured: Array<{ name: string; arguments: Record<string, unknown> }> = [];
    const mockFetch = createMockFetch(captured, { failTool: "update-exceptions" });

    for (const tool of OFFICIAL_MUTATION_TOOLS) {
      const args = tool === "create-sale-order-b2c" ? { order_id: `ORD-${tool}` } : { ref: tool };
      const created = await createApprovalRequest(TEST_ENV, tool, args, `req-${tool}`, "https://example.com");
      const ok = await approveMutationRequest(TEST_ENV, created.approvalId, TEST_ENV.OWNER_APPROVAL_KEY!);
      assert.equal(ok.ok, true);

      const res = await handleMcpRequest(
        mcpPost({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: tool, arguments: { ...args, [APPROVAL_ID_ARG_KEY]: created.approvalId } },
        }),
        TEST_ENV,
        mockFetch,
        { grantedScopes: ["mcp:read", "mcp:write"] }
      );
      const body = (await res.json()) as { result?: { content: Array<{ text: string }> }; error?: unknown };
      if (tool === "update-exceptions") {
        assert.ok(body.error, "Expected error from failed upstream mutation");
        assert.equal((await getApprovalRequest(TEST_ENV, created.approvalId))?.status, "failed_ambiguous");
      } else {
        assert.equal(body.result?.content[0].text, `MOCK_OK:${tool}`);
        assert.equal((await getApprovalRequest(TEST_ENV, created.approvalId))?.status, "completed");
      }
    }
    assert.equal(captured.length, 5);
  });
});
