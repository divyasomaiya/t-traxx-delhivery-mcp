import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ErrorCode,
} from "@modelcontextprotocol/sdk/types.js";
import { loadConfig } from "./config.ts";
import {
  CONFIRMATION_ARG_KEY,
  stripConfirmationArg,
  verifyAndConsumeConfirmation,
} from "./mutation-guard.ts";
import { TokenManager } from "./token-manager.ts";
import { classifyTool } from "./tool-policy.ts";
import type { Env } from "./types.ts";
import { UpstreamMcpClient } from "./upstream-client.ts";

const SERVER_NAME = "t-traxx-delhivery-mcp";
const SERVER_VERSION = "1.3.0";

// Per-isolate upstream cache
let cachedKey = "";
let cachedClient: UpstreamMcpClient | null = null;

function getUpstreamClient(env: Env, fetchImpl?: typeof fetch): UpstreamMcpClient {
  const config = loadConfig(env);
  const key = `${config.tokenUrl}|${config.clientId}|${config.clientCms}|${config.mcpUrl}`;
  if (!fetchImpl && cachedClient && cachedKey === key) {
    return cachedClient;
  }
  const tokenManager = new TokenManager({
    tokenUrl: config.tokenUrl,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    fetchImpl,
  });
  const client = new UpstreamMcpClient({ config, tokenManager, fetchImpl });
  if (!fetchImpl) {
    cachedKey = key;
    cachedClient = client;
  }
  return client;
}

/**
 * Create a fresh official MCP SDK Server wired to the DelhiveryOne upstream
 * client with full V1.3 22-tool policy (17 read/calc + 5 owner-confirmed mutations).
 */
export function createDelhiveryMcpServer(
  env: Env,
  requestId: string,
  fetchImpl?: typeof fetch
): Server {
  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    { capabilities: { tools: { listChanged: false } } }
  );

  const client = getUpstreamClient(env, fetchImpl);

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    let allTools;
    try {
      allTools = await client.listTools(requestId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "unknown";
      console.log(
        JSON.stringify({
          event: "tools_list_handler_failure",
          request_id: requestId,
          error_category: msg.includes("mint upstream access token")
            ? "token_mint_failed"
            : msg.includes("Upstream MCP gateway returned HTTP")
              ? "upstream_http_error"
              : msg.includes("JSON-RPC error")
                ? "upstream_jsonrpc_error"
                : "upstream_list_failed",
        })
      );
      throw err;
    }
    const exposedTools = allTools.filter((tool) => {
      const info = classifyTool(tool.name);
      return info.classification === "read_only" || info.classification === "mutation";
    });
    const mutationCount = exposedTools.filter(
      (tool) => classifyTool(tool.name).classification === "mutation"
    ).length;
    console.log(
      JSON.stringify({
        event: "mcp_tools_list",
        request_id: requestId,
        upstream_count: allTools.length,
        allowed_count: exposedTools.length,
        read_only_count: exposedTools.length - mutationCount,
        mutation_count: mutationCount,
      })
    );
    return {
      tools: exposedTools.map((tool) => {
        const info = classifyTool(tool.name);
        const baseDesc = tool.description ?? "";
        const description =
          info.classification === "mutation"
            ? `[REQUIRES OWNER CONFIRMATION] ${baseDesc}`.trim()
            : baseDesc;
        return {
          name: tool.name,
          description,
          inputSchema: (tool.inputSchema as { type: "object"; properties?: Record<string, unknown> }) ?? {
            type: "object",
            properties: {},
          },
        };
      }),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const toolName = req.params.name;
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;
    const info = classifyTool(toolName);

    console.log(
      JSON.stringify({
        event: "mcp_tools_call",
        request_id: requestId,
        tool: toolName,
        classification: info.classification,
        allowed: info.allowed,
        requires_confirmation: info.requiresConfirmation,
      })
    );

    if (info.classification === "blocked" || info.classification === "unknown") {
      throw new McpError(
        ErrorCode.InvalidRequest,
        info.reason ?? `Tool "${toolName}" is blocked by policy`
      );
    }

    let forwardArgs = args;

    if (info.classification === "mutation") {
      const confirmationToken =
        typeof args[CONFIRMATION_ARG_KEY] === "string"
          ? (args[CONFIRMATION_ARG_KEY] as string)
          : undefined;
      const check = await verifyAndConsumeConfirmation(
        env,
        toolName,
        args,
        confirmationToken,
        requestId
      );
      if (!check.valid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          check.reason ?? `Explicit owner confirmation required for "${toolName}"`
        );
      }
      forwardArgs = stripConfirmationArg(args);
    }

    const result = (await client.callTool(toolName, forwardArgs, requestId)) as {
      content?: Array<{ type: string; text?: string }>;
      isError?: boolean;
    };

    if (info.classification === "mutation") {
      console.log(
        JSON.stringify({
          event: "mutation_executed",
          request_id: requestId,
          tool: toolName,
          is_error: Boolean(result?.isError),
        })
      );
    }

    return {
      content: Array.isArray(result?.content) && result.content.length > 0
        ? result.content.map((c) => ({ type: "text" as const, text: String(c.text ?? "") }))
        : [{ type: "text" as const, text: JSON.stringify(result ?? {}) }],
      isError: Boolean(result?.isError),
    };
  });

  return server;
}

/**
 * Handle an authenticated MCP Streamable HTTP request using the official
 * `@modelcontextprotocol/sdk` `WebStandardStreamableHTTPServerTransport`.
 */
export async function handleMcpRequest(
  request: Request,
  env: Env,
  fetchImpl?: typeof fetch
): Promise<Response> {
  const requestId = crypto.randomUUID();
  let jsonrpcMethod: string | undefined;
  let protocolVersion = request.headers.get("mcp-protocol-version") ?? undefined;
  if (request.method === "POST") {
    try {
      const peek = (await request.clone().json()) as {
        method?: string;
        params?: { protocolVersion?: string };
      };
      if (typeof peek?.method === "string") jsonrpcMethod = peek.method;
      if (typeof peek?.params?.protocolVersion === "string") {
        protocolVersion = peek.params.protocolVersion;
      }
    } catch {
      // Ignore non-JSON body during diagnostic peek
    }
  }

  console.log(
    JSON.stringify({
      event: "mcp_http_request",
      request_id: requestId,
      method: request.method,
      path: new URL(request.url).pathname,
      jsonrpc_method: jsonrpcMethod,
      protocol_version: protocolVersion,
    })
  );

  try {
    const server = createDelhiveryMcpServer(env, requestId, fetchImpl);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await server.connect(transport);
    const response = await transport.handleRequest(request);
    let errorCode: unknown;
    try {
      const respBody = (await response.clone().json()) as { error?: { code?: unknown } };
      if (respBody?.error && respBody.error.code !== undefined) {
        errorCode = respBody.error.code;
      }
    } catch {
      // Non-JSON or empty response (e.g. 202)
    }
    console.log(
      JSON.stringify({
        event: "mcp_http_response",
        request_id: requestId,
        jsonrpc_method: jsonrpcMethod,
        status: response.status,
        error_code: errorCode,
      })
    );
    return response;
  } catch (err) {
    console.log(
      JSON.stringify({
        event: "mcp_http_error",
        request_id: requestId,
        message: err instanceof Error ? err.message : "Internal MCP error",
      })
    );
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32000,
          message: err instanceof Error ? err.message : "MCP gateway error",
          data: { request_id: requestId },
        },
        id: null,
      }),
      {
        status: 500,
        headers: { "Content-Type": "application/json" },
      }
    );
  }
}
