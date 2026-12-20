export interface D1RunResult {
  success: boolean;
  meta: {
    changes?: number;
  };
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  run(): Promise<D1RunResult>;
  first?<T = Record<string, unknown>>(): Promise<T | null>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  D1_AUTH_URL: string;
  D1_MCP_URL: string;
  D1_USER_EMAIL?: string;
  D1_CLIENT_ID?: string;
  D1_CLIENT_SECRET?: string;
  D1_REALM?: string;
  D1_CLIENT_CMS?: string;
  GATEWAY_API_KEY?: string;
  OAUTH_SIGNING_SECRET?: string;
  OWNER_APPROVAL_KEY?: string;
  OAUTH_STATE?: D1DatabaseLike;
  OAUTH_KV?: unknown;
}

export interface ValidatedConfig {
  authUrl: string;
  mcpUrl: string;
  tokenUrl: string;
  realm: string;
  clientId: string;
  clientSecret: string;
  clientCms: string;
  userEmail: string;
  gatewayApiKey: string;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}
