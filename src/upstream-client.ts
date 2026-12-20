import type { McpTool, ValidatedConfig } from "./types.ts";
import { TokenManager } from "./token-manager.ts";

// 5-minute tools cache TTL matching d1-mcp-mint v1.0.7
const TOOLS_CACHE_TTL_MS = 300_000;
// Conservative response size cap for Cloudflare Workers free tier (5 MB)
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 30_000;

export interface UpstreamClientOptions {
  config: ValidatedConfig;
  tokenManager: TokenManager;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

/**
 * Parse SSE-formatted response (`data: {...}`) from the DelhiveryOne MCP gateway,
 * falling back to plain JSON if not SSE. Mirrors d1-mcp-mint v1.0.7.
 */
export function parseSseOrJson(text: string): Record<string, unknown> {
  const lines = text.trim().split("\n");
  for (const line of lines) {
    if (line.startsWith("data: ")) {
      return JSON.parse(line.slice(6)) as Record<string, unknown>;
    }
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/**
 * Extract upstream request ID from headers or JSON body if available.
 */
export function extractUpstreamRequestId(
  headers: Headers,
  body?: Record<string, unknown>
): string | null {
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
        const record = nested as Record<string, unknown>;
        for (const key of ["request_id", "requestID", "requestId"]) {
          if (record[key]) return String(record[key]);
        }
      }
    }
  }

  return null;
}

export class UpstreamMcpClient {
  private readonly config: ValidatedConfig;
  private readonly tokenManager: TokenManager;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private toolsCache: McpTool[] | null = null;
  private toolsFetchedAtMs = 0;

  constructor(options: UpstreamClientOptions) {
    this.config = options.config;
    this.tokenManager = options.tokenManager;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.now = options.now ?? (() => Date.now());
  }

  private async buildHeaders(requestId: string): Promise<Record<string, string>> {
    const token = await this.tokenManager.getToken(requestId);
    return {
      Authorization: `Bearer ${token}`,
      "x-hq-client-id": this.config.clientCms,
      "X-UCP-User-Email": this.config.userEmail,
      "X-UCP-Realm": this.config.realm,
      "X-Request-ID": requestId,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
  }

  private async postRpc(
    method: string,
    params: Record<string, unknown>,
    requestId: string
  ): Promise<{ data: Record<string, unknown>; upstreamRequestId: string | null }> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

    try {
      const headers = await this.buildHeaders(requestId);
      console.log(
        JSON.stringify({
          event: "upstream_fetch_start",
          request_id: requestId,
          method,
        })
      );
      let response: Response;
      try {
        response = await this.fetchImpl(this.config.mcpUrl, {
          method: "POST",
          headers,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
          }),
          signal: controller.signal,
        });
      } catch (fetchErr) {
        console.log(
          JSON.stringify({
            event: "upstream_fetch_failure",
            request_id: requestId,
            method,
            error_category:
              fetchErr instanceof Error && fetchErr.name === "AbortError"
                ? "timeout"
                : "network_error",
          })
        );
        throw fetchErr;
      }

      console.log(
        JSON.stringify({
          event: "upstream_rpc_response",
          request_id: requestId,
          method,
          upstream_status: response.status,
        })
      );

      if (!response.ok) {
        if (response.status === 401) {
          this.tokenManager.invalidate();
        }
        const upstreamRequestId = extractUpstreamRequestId(response.headers);
        const suffix = upstreamRequestId ? ` upstream_request_id=${upstreamRequestId}` : "";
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

  async listTools(requestId: string): Promise<McpTool[]> {
    if (this.toolsCache && this.now() - this.toolsFetchedAtMs < TOOLS_CACHE_TTL_MS) {
      return this.toolsCache;
    }

    const { data, upstreamRequestId } = await this.postRpc("tools/list", {}, requestId);
    if (data.error && typeof data.error === "object") {
      const errObj = data.error as Record<string, unknown>;
      const code = errObj.code ?? "unknown";
      console.log(
        JSON.stringify({
          event: "upstream_tools_list_error",
          request_id: requestId,
          upstream_request_id: upstreamRequestId,
          error_code: code,
        })
      );
      throw new Error(
        `Upstream tools/list returned JSON-RPC error code=${String(code)} (request_id=${requestId})`
      );
    }

    const result = (data.result ?? {}) as Record<string, unknown>;
    const rawTools = Array.isArray(result.tools) ? result.tools : [];

    const tools: McpTool[] = rawTools
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object" && typeof (item as Record<string, unknown>).name === "string"))
      .map((tool) => ({
        name: String(tool.name),
        description: typeof tool.description === "string" ? tool.description : "",
        inputSchema:
          tool.inputSchema && typeof tool.inputSchema === "object"
            ? (tool.inputSchema as Record<string, unknown>)
            : { type: "object", properties: {} },
      }));

    console.log(
      JSON.stringify({
        event: "upstream_tools_list",
        request_id: requestId,
        upstream_request_id: upstreamRequestId,
        tool_count: tools.length,
        tool_names: tools.map((t) => t.name),
      })
    );

    this.toolsCache = tools;
    this.toolsFetchedAtMs = this.now();
    return tools;
  }

  async callTool(
    name: string,
    args: Record<string, unknown>,
    requestId: string
  ): Promise<unknown> {
    const { data } = await this.postRpc("tools/call", { name, arguments: args }, requestId);
    if (data.error) {
      throw new Error(`Upstream tool error (request_id=${requestId})`);
    }
    return data.result ?? { content: [] };
  }
}
