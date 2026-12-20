import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { constantTimeEqual } from "./auth.ts";
import { getSecretStatus } from "./config.ts";
import { handleMcpRequest } from "./mcp-handler.ts";
import type { Env } from "./types.ts";

const SERVER_NAME = "t-traxx-delhivery-mcp";
const SERVER_VERSION = "1.3.0";

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

interface OAuthHelpersLike {
  parseAuthRequest(request: Request): Promise<{
    clientId: string;
    redirectUri: string;
    scope: string[];
    state: string;
    responseType: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
  }>;
  completeAuthorization(options: {
    request: unknown;
    userId: string;
    metadata: Record<string, unknown>;
    scope: string[];
    props: Record<string, unknown>;
  }): Promise<{ redirectTo: string }>;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderApprovalPage(actionUrl: string, clientId: string, scopes: string[]): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize T-TRAXX DelhiveryOne MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 420px; margin: 48px auto; padding: 0 16px; color: #111; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 24px; }
    label { display: block; margin-top: 16px; font-weight: 600; font-size: 14px; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px; margin-top: 6px; border: 1px solid #bbb; border-radius: 6px; }
    button { margin-top: 18px; width: 100%; padding: 10px; background: #111; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .note { font-size: 12px; color: #555; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Read-Only Access</h2>
    <p>Client <code>${escapeHtml(clientId.slice(0, 24))}</code> requests scopes: <code>${escapeHtml(scopes.join(" ") || "mcp:read")}</code>.</p>
    <form method="POST" action="${escapeHtml(actionUrl)}">
      <label for="owner_key">Business Owner Approval Passphrase</label>
      <input id="owner_key" name="owner_key" type="password" required autocomplete="off" />
      <button type="submit">Approve Read-Only Access</button>
    </form>
    <p class="note">Only the 5 verified read-only DelhiveryOne tools are exposed.</p>
  </div>
</body>
</html>`;
}

const apiHandler = {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleMcpRequest(request, env);
  },
};

const defaultHandler = {
  async fetch(request: Request, env: Env & { OAUTH_PROVIDER?: OAuthHelpersLike }): Promise<Response> {
    const requestId = crypto.randomUUID();
    const url = new URL(request.url);

    if (url.pathname === "/health" && request.method === "GET") {
      const secrets = getSecretStatus(env);
      const coreReady =
        secrets.D1_AUTH_URL &&
        secrets.D1_MCP_URL &&
        secrets.D1_REALM &&
        secrets.D1_CLIENT_ID &&
        secrets.D1_CLIENT_SECRET &&
        secrets.D1_CLIENT_CMS;
      return new Response(
        JSON.stringify({
          service: SERVER_NAME,
          version: SERVER_VERSION,
          sdk: "@cloudflare/workers-oauth-provider + @modelcontextprotocol/sdk",
          mode: "read-write-guarded",
          official_tool_count: 22,
          read_only_tool_count: 17,
          mutation_tool_count: 5,
          ready: coreReady,
          oauth_kv_bound: Boolean(env.OAUTH_KV),
          owner_key_configured: secrets.OWNER_APPROVAL_KEY,
          request_id: requestId,
        }),
        { status: 200, headers: { "Content-Type": "application/json", ...SECURITY_HEADERS } }
      );
    }

    if (url.pathname === "/authorize") {
      if (!env.OAUTH_PROVIDER) {
        return new Response("OAuth provider not initialized", {
          status: 503,
          headers: SECURITY_HEADERS,
        });
      }

      const authReq = await env.OAUTH_PROVIDER.parseAuthRequest(request);
      if (!authReq.clientId) {
        return new Response("Invalid OAuth authorization request", {
          status: 400,
          headers: SECURITY_HEADERS,
        });
      }

      if (request.method === "GET") {
        console.log(
          JSON.stringify({
            event: "oauth_authorize_get",
            request_id: requestId,
            client_id_prefix: authReq.clientId.slice(0, 8),
          })
        );
        return new Response(
          renderApprovalPage(url.pathname + url.search, authReq.clientId, authReq.scope),
          { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS } }
        );
      }

      if (request.method === "POST") {
        const ownerApprovalKey = (env.OWNER_APPROVAL_KEY ?? "").trim();
        const form = await request.formData();
        const providedKey = String(form.get("owner_key") ?? "");

        if (!ownerApprovalKey || !providedKey || !constantTimeEqual(providedKey, ownerApprovalKey)) {
          console.log(
            JSON.stringify({
              event: "oauth_authorize_denied",
              request_id: requestId,
              client_id_prefix: authReq.clientId.slice(0, 8),
            })
          );
          return new Response("Authorization denied: invalid owner approval passphrase", {
            status: 403,
            headers: SECURITY_HEADERS,
          });
        }

        const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
          request: authReq,
          userId: "t-traxx-owner",
          metadata: { label: "T-TRAXX Business Owner" },
          scope: authReq.scope.length > 0 ? authReq.scope : ["mcp:read"],
          props: { role: "owner" },
        });

        console.log(
          JSON.stringify({
            event: "oauth_authorize_approved",
            request_id: requestId,
            client_id_prefix: authReq.clientId.slice(0, 8),
          })
        );

        return new Response(null, {
          status: 302,
          headers: { Location: redirectTo, ...SECURITY_HEADERS },
        });
      }

      return new Response("Method not allowed", { status: 405, headers: SECURITY_HEADERS });
    }

    return new Response(JSON.stringify({ error: "Not found", request_id: requestId }), {
      status: 404,
      headers: { "Content-Type": "application/json", ...SECURITY_HEADERS },
    });
  },
};

export default new OAuthProvider({
  apiRoute: "/mcp",
  apiHandler,
  defaultHandler,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
  scopesSupported: ["mcp:read"],
  allowImplicitFlow: false,
  resourceMetadata: {
    resource: "https://t-traxx-delhivery-mcp.chhedadivya19.workers.dev/mcp",
  },
  onError: (err) => {
    console.log(
      JSON.stringify({
        event: "oauth_provider_error",
        code: err.code,
        status: err.status,
      })
    );
  },
} as ConstructorParameters<typeof OAuthProvider>[0]);
