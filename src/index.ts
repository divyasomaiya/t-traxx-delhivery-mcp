import { extractApiKey, isAuthorized } from "./auth.ts";
import { getSecretStatus, loadConfig } from "./config.ts";
import {
  getAuthorizationServerMetadata,
  getProtectedResourceMetadata,
  handleAuthorizeGet,
  handleAuthorizePost,
  handleRegister,
  handleToken,
  verifyOAuthAccessToken,
} from "./oauth.ts";
import { TokenManager } from "./token-manager.ts";
import { evaluateToolPolicy } from "./tool-policy.ts";
import type { Env, JsonRpcRequest, JsonRpcResponse } from "./types.ts";
import { UpstreamMcpClient } from "./upstream-client.ts";

const SERVER_NAME = "t-traxx-delhivery-mcp";
const SERVER_VERSION = "1.1.0";
const MCP_PROTOCOL_VERSION = "2024-11-05";

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  requestId: string
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      data: { request_id: requestId },
    },
  };
}

// Per-isolate caches (no paid KV/DO required for ₹0/month target)
let cachedTokenManagerKey = "";
let cachedTokenManager: TokenManager | null = null;
let cachedUpstreamClient: UpstreamMcpClient | null = null;

function getUpstreamClient(env: Env, fetchImpl?: typeof fetch): {
  client: UpstreamMcpClient;
  gatewayApiKey: string;
} {
  const config = loadConfig(env);
  const key = `${config.tokenUrl}|${config.clientId}|${config.clientCms}|${config.mcpUrl}`;

  if (!fetchImpl && cachedUpstreamClient && cachedTokenManager && cachedTokenManagerKey === key) {
    return { client: cachedUpstreamClient, gatewayApiKey: config.gatewayApiKey };
  }

  const tokenManager = new TokenManager({
    tokenUrl: config.tokenUrl,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    fetchImpl,
  });

  const client = new UpstreamMcpClient({
    config,
    tokenManager,
    fetchImpl,
  });

  if (!fetchImpl) {
    cachedTokenManagerKey = key;
    cachedTokenManager = tokenManager;
    cachedUpstreamClient = client;
  }

  return { client, gatewayApiKey: config.gatewayApiKey };
}

export async function handleRequest(
  request: Request,
  env: Env,
  fetchImpl?: typeof fetch
): Promise<Response> {
  const requestId = crypto.randomUUID();
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...SECURITY_HEADERS,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, X-API-Key, Content-Type",
      },
    });
  }

  if (url.pathname === "/health" && request.method === "GET") {
    const secrets = getSecretStatus(env);
    const coreReady =
      secrets.D1_AUTH_URL &&
      secrets.D1_MCP_URL &&
      secrets.D1_REALM &&
      secrets.D1_CLIENT_ID &&
      secrets.D1_CLIENT_SECRET &&
      secrets.D1_CLIENT_CMS &&
      secrets.GATEWAY_API_KEY;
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
      request_id: requestId,
    });
  }

  const origin = url.origin;

  // OAuth 2.1 discovery metadata (RFC 9728 & RFC 8414)
  if (url.pathname === "/.well-known/oauth-protected-resource" && request.method === "GET") {
    return jsonResponse(getProtectedResourceMetadata(origin));
  }
  if (url.pathname === "/.well-known/oauth-authorization-server" && request.method === "GET") {
    return jsonResponse(getAuthorizationServerMetadata(origin));
  }

  // OAuth 2.1 endpoints (require OAUTH_SIGNING_SECRET, OWNER_APPROVAL_KEY, and D1 OAUTH_STATE)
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
      Allow: "POST, OPTIONS",
    });
  }

  // Validate required configuration & enforce HTTPS
  let gatewayApiKey: string;
  let client: UpstreamMcpClient;
  try {
    const initialized = getUpstreamClient(env, fetchImpl);
    client = initialized.client;
    gatewayApiKey = initialized.gatewayApiKey;
  } catch (err) {
    return jsonResponse(
      rpcError(
        null,
        -32000,
        err instanceof Error ? err.message : "Gateway configuration error",
        requestId
      ),
      503
    );
  }

  // Authenticate incoming MCP client via GATEWAY_API_KEY OR valid OAuth 2.1 access token
  const bearerToken = extractApiKey(request);
  const apiKeyOk = isAuthorized(request, gatewayApiKey);
  const oauthOk =
    !apiKeyOk && bearerToken && oauthSigningSecret
      ? await verifyOAuthAccessToken(bearerToken, oauthSigningSecret, `${origin}/mcp`)
      : false;

  if (!apiKeyOk && !oauthOk) {
    return jsonResponse(
      rpcError(null, -32001, "Unauthorized: invalid or missing API key or OAuth token", requestId),
      401,
      {
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
      }
    );
  }

  // Parse JSON-RPC 2.0 body
  let body: JsonRpcRequest;
  try {
    const parsed = (await request.json()) as Partial<JsonRpcRequest>;
    if (!parsed || parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string") {
      return jsonResponse(rpcError(null, -32600, "Invalid JSON-RPC 2.0 request", requestId), 400);
    }
    body = parsed as JsonRpcRequest;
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
              tools: { listChanged: false },
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
          },
        } satisfies JsonRpcResponse);
      }

      case "notifications/initialized": {
        return new Response(null, { status: 202, headers: SECURITY_HEADERS });
      }

      case "ping": {
        return jsonResponse({ jsonrpc: "2.0", id: rpcId, result: {} } satisfies JsonRpcResponse);
      }

      case "tools/list": {
        const allTools = await client.listTools(requestId);
        const filteredTools = allTools.filter((tool) => evaluateToolPolicy(tool.name).allowed);
        console.log(
          JSON.stringify({
            event: "mcp_tools_list",
            request_id: requestId,
            upstream_count: allTools.length,
            allowed_count: filteredTools.length,
          })
        );
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpcId,
          result: { tools: filteredTools },
        } satisfies JsonRpcResponse);
      }

      case "tools/call": {
        const params = (body.params ?? {}) as Record<string, unknown>;
        const toolName = typeof params.name === "string" ? params.name : "";
        const toolArgs =
          params.arguments && typeof params.arguments === "object"
            ? (params.arguments as Record<string, unknown>)
            : {};

        const policy = evaluateToolPolicy(toolName);
        console.log(
          JSON.stringify({
            event: "mcp_tools_call",
            request_id: requestId,
            tool: toolName,
            allowed: policy.allowed,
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
          result,
        } satisfies JsonRpcResponse);
      }

      default: {
        return jsonResponse(
          rpcError(rpcId, -32601, `Method not found: ${body.method}`, requestId),
          404
        );
      }
    }
  } catch (err) {
    // Sanitized error response: never leak credentials, tokens, or upstream stack traces
    const message = err instanceof Error ? err.message : "Upstream gateway failure";
    return jsonResponse(rpcError(rpcId, -32002, message, requestId), 502);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
