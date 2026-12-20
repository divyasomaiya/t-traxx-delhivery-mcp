import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { constantTimeEqual } from "./auth.ts";
import { getSecretStatus } from "./config.ts";
import { handleMcpRequest } from "./mcp-handler.ts";
import {
  approveMutationRequest,
  denyMutationRequest,
  getApprovalRequest,
} from "./mutation-guard.ts";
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
  const effectiveScopes = scopes.length > 0 ? scopes : ["mcp:read"];
  const grantsWrite = effectiveScopes.includes("mcp:write");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize T-TRAXX DelhiveryOne MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 460px; margin: 48px auto; padding: 0 16px; color: #111; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 24px; }
    label { display: block; margin-top: 16px; font-weight: 600; font-size: 14px; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px; margin-top: 6px; border: 1px solid #bbb; border-radius: 6px; }
    button { margin-top: 18px; width: 100%; padding: 10px; background: #111; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .note { font-size: 12px; color: #555; margin-top: 12px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize DelhiveryOne MCP Access</h2>
    <p>Client <code>${escapeHtml(clientId.slice(0, 24))}</code> requests scopes: <code>${escapeHtml(effectiveScopes.join(" "))}</code>.</p>
    <p class="note"><strong>17 read/calculation tools</strong> (<code>mcp:read</code>) are enabled immediately.<br/>
    <strong>5 guarded operational tools</strong> (<code>mcp:write</code>) are ${grantsWrite ? "included in this grant, but STILL require separate per-operation owner approval in the browser" : "NOT included in this read-only grant"}.</p>
    <form method="POST" action="${escapeHtml(actionUrl)}">
      <label for="owner_key">Business Owner Approval Passphrase</label>
      <input id="owner_key" name="owner_key" type="password" required autocomplete="off" />
      <button type="submit">${grantsWrite ? "Approve Scoped Access" : "Approve Read-Only Access"}</button>
    </form>
    <p class="note">Never share your passphrase in AI chat.</p>
  </div>
</body>
</html>`;
}

function renderMutationApprovalPage(
  approvalId: string,
  toolName: string,
  argsJson: string,
  argsDigest: string,
  status: string,
  expiresAtMs: number,
  authenticated: boolean
): string {
  const isPending = status === "pending";
  let prettyArgs = argsJson;
  try {
    prettyArgs = JSON.stringify(JSON.parse(argsJson), null, 2);
  } catch {
    // Keep raw JSON string
  }
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Approve Operation — T-TRAXX MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 560px; margin: 40px auto; padding: 0 16px; color: #111; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 24px; }
    pre { background: #f6f8fa; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
    label { display: block; margin-top: 16px; font-weight: 600; font-size: 14px; }
    input[type="password"] { width: 100%; box-sizing: border-box; padding: 10px; margin-top: 6px; border: 1px solid #bbb; border-radius: 6px; }
    .actions { display: flex; gap: 12px; margin-top: 18px; }
    button { flex: 1; padding: 10px; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .approve { background: #111; color: #fff; }
    .deny { background: #e5e7eb; color: #111; }
    .meta { font-size: 12px; color: #555; margin-top: 8px; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Review Operational Mutation</h2>
    <p><strong>Operation:</strong> <code>${escapeHtml(toolName)}</code></p>
    <p><strong>Status:</strong> <code>${escapeHtml(status)}</code></p>
    <p><strong>Arguments Digest (SHA-256):</strong> <code>${escapeHtml(argsDigest)}</code></p>
    <p><strong>Expires At:</strong> <code>${escapeHtml(new Date(expiresAtMs).toISOString())}</code></p>
    ${
      authenticated
        ? `<pre>${escapeHtml(prettyArgs)}</pre>`
        : `<p class="meta">Customer arguments are protected. Authenticate with your owner passphrase below to view the exact payload before approving.</p>`
    }
    ${
      isPending
        ? `<form method="POST" action="/approve-mutation?id=${encodeURIComponent(approvalId)}">
            <label for="owner_key">Business Owner Approval Passphrase</label>
            <input id="owner_key" name="owner_key" type="password" required autocomplete="off" />
            <div class="actions">
              ${
                authenticated
                  ? `<button class="approve" type="submit" name="decision" value="approve">Approve Exact Operation</button>`
                  : `<button class="approve" type="submit" name="decision" value="review">View Exact Arguments</button>`
              }
              <button class="deny" type="submit" name="decision" value="deny">Deny</button>
            </div>
          </form>
          <p class="meta">This approval is single-use, expiring, and bound to the exact arguments digest shown above. Never share your passphrase in AI chat.</p>`
        : `<p class="meta">This request is no longer pending (status: <code>${escapeHtml(status)}</code>).</p>`
    }
  </div>
</body>
</html>`;
}

const apiHandler = {
  async fetch(
    request: Request,
    env: Env,
    ctx?: { props?: { scopes?: string[]; role?: string } }
  ): Promise<Response> {
    const grantedScopes = Array.isArray(ctx?.props?.scopes) ? ctx.props.scopes : ["mcp:read"];
    return handleMcpRequest(request, env, undefined, {
      baseUrl: new URL(request.url).origin,
      grantedScopes,
    });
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
          scopes_supported: ["mcp:read", "mcp:write"],
          approval_endpoint: "/approve-mutation",
          d1_state_bound: Boolean(env.OAUTH_STATE),
          ready: coreReady,
          oauth_kv_bound: Boolean(env.OAUTH_KV),
          owner_key_configured: secrets.OWNER_APPROVAL_KEY,
          request_id: requestId,
        }),
        { status: 200, headers: { "Content-Type": "application/json", ...SECURITY_HEADERS } }
      );
    }

    if (url.pathname === "/approve-mutation") {
      const approvalId = (url.searchParams.get("id") ?? "").trim();
      if (!approvalId) {
        return new Response("Missing approval request id", { status: 400, headers: SECURITY_HEADERS });
      }
      if (request.method === "GET") {
        const record = await getApprovalRequest(env, approvalId);
        if (!record) {
          return new Response("Approval request not found", { status: 404, headers: SECURITY_HEADERS });
        }
        return new Response(
          renderMutationApprovalPage(
            record.id,
            record.tool_name,
            record.args_json,
            record.args_digest,
            record.status,
            record.expires_at,
            false
          ),
          { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS } }
        );
      }
      if (request.method === "POST") {
        const form = await request.formData();
        const ownerKey = String(form.get("owner_key") ?? "");
        const decision = String(form.get("decision") ?? "review");
        if (decision === "review") {
          const configuredKey = (env.OWNER_APPROVAL_KEY ?? "").trim();
          if (!configuredKey || !ownerKey || !constantTimeEqual(ownerKey, configuredKey)) {
            return new Response("Invalid owner approval passphrase", {
              status: 403,
              headers: { "Content-Type": "text/plain; charset=utf-8", ...SECURITY_HEADERS },
            });
          }
          const record = await getApprovalRequest(env, approvalId);
          if (!record) {
            return new Response("Approval request not found", { status: 404, headers: SECURITY_HEADERS });
          }
          return new Response(
            renderMutationApprovalPage(
              record.id,
              record.tool_name,
              record.args_json,
              record.args_digest,
              record.status,
              record.expires_at,
              true
            ),
            { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS } }
          );
        }
        const result =
          decision === "deny"
            ? await denyMutationRequest(env, approvalId, ownerKey)
            : await approveMutationRequest(env, approvalId, ownerKey);
        return new Response(result.message, {
          status: result.status,
          headers: { "Content-Type": "text/plain; charset=utf-8", ...SECURITY_HEADERS },
        });
      }
      return new Response("Method not allowed", { status: 405, headers: SECURITY_HEADERS });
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

        const grantedScopes = authReq.scope.length > 0 ? authReq.scope : ["mcp:read"];
        const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
          request: authReq,
          userId: "t-traxx-owner",
          metadata: { label: "T-TRAXX Business Owner" },
          scope: grantedScopes,
          props: { role: "owner", scopes: grantedScopes },
        });

        console.log(
          JSON.stringify({
            event: "oauth_authorize_approved",
            request_id: requestId,
            client_id_prefix: authReq.clientId.slice(0, 8),
            scopes: grantedScopes,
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
  scopesSupported: ["mcp:read", "mcp:write"],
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
