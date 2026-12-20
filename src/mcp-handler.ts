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
  APPROVAL_ID_ARG_KEY,
  CONFIRMATION_ARG_KEY,
  createApprovalRequest,
  recordMutationOutcome,
  stripConfirmationArgs,
  validateMutationArgs,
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

export interface McpRequestOptions {
  /** Base origin URL used to build `/approve-mutation?id=...` links. */
  baseUrl?: string;
  /** Granted OAuth scopes for this caller. Existing read-only grants do not include `mcp:write`. */
  grantedScopes?: string[];
}

function attachMutationConfirmationSchema(
  rawSchema: Record<string, unknown> | undefined
): { type: "object"; properties?: Record<string, unknown>; required?: string[] } {
  const baseProps =
    rawSchema?.properties && typeof rawSchema.properties === "object"
      ? (rawSchema.properties as Record<string, unknown>)
      : {};
  const required = Array.isArray(rawSchema?.required)
    ? rawSchema.required.filter((k): k is string => typeof k === "string")
    : undefined;

  return {
    type: "object",
    properties: {
      ...baseProps,
      [APPROVAL_ID_ARG_KEY]: {
        type: "string",
        description:
          "Optional owner approval request ID obtained after the owner approves the exact operation in the browser UI (/approve-mutation). Stripped before calling DelhiveryOne.",
      },
      [CONFIRMATION_ARG_KEY]: {
        type: "string",
        description:
          "Optional signed owner confirmation token bound to this exact operation and arguments. Stripped before calling DelhiveryOne.",
      },
    },
    ...(required && required.length > 0 ? { required } : {}),
  };
}

/**
 * Create a fresh official MCP SDK Server wired to the DelhiveryOne upstream
 * client with full V1.3 22-tool policy (17 read/calc + 5 owner-confirmed mutations).
 */
export function createDelhiveryMcpServer(
  env: Env,
  requestId: string,
  fetchImpl?: typeof fetch,
  options: McpRequestOptions = {}
): Server {
  const server = new Server(
    { name: SERVER_NAME, version: SERVER_VERSION },
    { capabilities: { tools: { listChanged: false } } }
  );

  const client = getUpstreamClient(env, fetchImpl);
  const baseUrl = options.baseUrl ?? "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev";
  const hasWriteScope =
    options.grantedScopes === undefined || options.grantedScopes.includes("mcp:write");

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
        const isMutation = info.classification === "mutation";
        const description = isMutation
          ? `[REQUIRES OWNER CONFIRMATION] ${baseDesc}`.trim()
          : baseDesc;
        return {
          name: tool.name,
          description,
          inputSchema: isMutation
            ? attachMutationConfirmationSchema(tool.inputSchema)
            : ((tool.inputSchema as { type: "object"; properties?: Record<string, unknown> }) ?? {
                type: "object",
                properties: {},
              }),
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
    let verifiedDigest: string | undefined;
    let verifiedApprovalId: string | undefined;

    if (info.classification === "mutation") {
      if (!hasWriteScope) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          `OAuth grant is read-only (mcp:read) and cannot invoke operational mutation tool "${toolName}". Re-authorize with mcp:write.`
        );
      }

      // Inspect cached/upstream schema if available to validate required arguments
      let upstreamSchema: Record<string, unknown> | undefined;
      try {
        const tools = await client.listTools(requestId);
        upstreamSchema = tools.find((t) => t.name === toolName)?.inputSchema;
      } catch {
        // Proceed with basic object validation if upstream list is temporarily unavailable
      }
      const validation = validateMutationArgs(toolName, args, upstreamSchema);
      if (!validation.valid) {
        throw new McpError(
          ErrorCode.InvalidParams,
          validation.reason ?? `Invalid arguments for "${toolName}"`
        );
      }

      const approvalId =
        typeof args[APPROVAL_ID_ARG_KEY] === "string"
          ? (args[APPROVAL_ID_ARG_KEY] as string)
          : undefined;
      const confirmationToken =
        typeof args[CONFIRMATION_ARG_KEY] === "string"
          ? (args[CONFIRMATION_ARG_KEY] as string)
          : undefined;

      // If neither approval ID nor token is supplied, create a pending browser approval request
      if (!approvalId && !confirmationToken) {
        const created = await createApprovalRequest(env, toolName, args, requestId, baseUrl);
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Owner confirmation required for "${toolName}". Ask the owner to open ${created.approvalUrl} and approve (do NOT ask for their passphrase in chat). Once approved, retry this tool with "${APPROVAL_ID_ARG_KEY}": "${created.approvalId}". (args_digest=${created.argsDigest})`
        );
      }

      const check = await verifyAndConsumeConfirmation(
        env,
        toolName,
        args,
        confirmationToken,
        requestId,
        Date.now(),
        undefined,
        approvalId
      );
      if (!check.valid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          check.reason ?? `Explicit owner confirmation required for "${toolName}"`
        );
      }
      verifiedDigest = check.argsDigest;
      verifiedApprovalId = check.approvalId;
      forwardArgs = stripConfirmationArgs(args);
    }

    let result: { content?: Array<{ type: string; text?: string }>; isError?: boolean };
    try {
      result = (await client.callTool(toolName, forwardArgs, requestId)) as {
        content?: Array<{ type: string; text?: string }>;
        isError?: boolean;
      };
    } catch (err) {
      if (info.classification === "mutation" && verifiedDigest) {
        await recordMutationOutcome(env, verifiedApprovalId, verifiedDigest, "failed_ambiguous");
      }
      throw err;
    }

    if (info.classification === "mutation" && verifiedDigest) {
      await recordMutationOutcome(
        env,
        verifiedApprovalId,
        verifiedDigest,
        result?.isError ? "failed_ambiguous" : "completed"
      );
      console.log(
        JSON.stringify({
          event: "mutation_executed",
          request_id: requestId,
          tool: toolName,
          approval_id: verifiedApprovalId,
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
  fetchImpl?: typeof fetch,
  options: McpRequestOptions = {}
): Promise<Response> {
  const requestId = crypto.randomUUID();
  const baseUrl = options.baseUrl ?? new URL(request.url).origin;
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
    const server = createDelhiveryMcpServer(env, requestId, fetchImpl, {
      ...options,
      baseUrl,
    });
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
