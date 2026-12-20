import type { Env, ValidatedConfig } from "./types.ts";

/**
 * Construct the OpenID Connect token endpoint URL matching d1-mcp-mint v1.0.7:
 *   f"{auth_url.rstrip('/')}/realms/{realm}/protocol/openid-connect/token"
 */
export function buildTokenUrl(authUrl: string, realm: string): string {
  const base = authUrl.trim().replace(/\/+$/, "");
  const cleanRealm = realm.trim();
  if (!base.startsWith("https://")) {
    throw new Error("D1_AUTH_URL must use HTTPS");
  }
  if (!cleanRealm) {
    throw new Error("D1_REALM is required");
  }
  return `${base}/realms/${encodeURIComponent(cleanRealm)}/protocol/openid-connect/token`;
}

/**
 * Mask a sensitive string for safe logging, showing only the first 4 characters.
 */
export function maskSensitive(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length > 4) {
    return `${trimmed.slice(0, 4)}****`;
  }
  return "****";
}

/**
 * Validate required Worker environment variables and enforce HTTPS.
 */
export function loadConfig(env: Env): ValidatedConfig {
  const authUrl = (env.D1_AUTH_URL ?? "").trim();
  const mcpUrl = (env.D1_MCP_URL ?? "").trim();
  const realm = (env.D1_REALM ?? "").trim();
  const clientId = (env.D1_CLIENT_ID ?? "").trim();
  const clientSecret = (env.D1_CLIENT_SECRET ?? "").trim();
  const clientCms = (env.D1_CLIENT_CMS ?? "").trim();
  const userEmail = (env.D1_USER_EMAIL ?? "").trim() || "--";
  const gatewayApiKey = (env.GATEWAY_API_KEY ?? "").trim();

  if (!authUrl.startsWith("https://")) {
    throw new Error("Configuration error: D1_AUTH_URL must use HTTPS");
  }
  if (!mcpUrl.startsWith("https://")) {
    throw new Error("Configuration error: D1_MCP_URL must use HTTPS");
  }

  const missing: string[] = [];
  if (!realm) missing.push("D1_REALM");
  if (!clientId) missing.push("D1_CLIENT_ID");
  if (!clientSecret) missing.push("D1_CLIENT_SECRET");
  if (!clientCms) missing.push("D1_CLIENT_CMS");
  if (!gatewayApiKey) missing.push("GATEWAY_API_KEY");

  if (missing.length > 0) {
    throw new Error(`Configuration error: missing required secrets (${missing.join(", ")})`);
  }

  return {
    authUrl,
    mcpUrl,
    tokenUrl: buildTokenUrl(authUrl, realm),
    realm,
    clientId,
    clientSecret,
    clientCms,
    userEmail,
    gatewayApiKey,
  };
}

/**
 * Return non-sensitive secret presence flags for health checks.
 */
export function getSecretStatus(env: Env): Record<string, boolean> {
  return {
    D1_AUTH_URL: Boolean((env.D1_AUTH_URL ?? "").trim()),
    D1_MCP_URL: Boolean((env.D1_MCP_URL ?? "").trim()),
    D1_REALM: Boolean((env.D1_REALM ?? "").trim()),
    D1_CLIENT_ID: Boolean((env.D1_CLIENT_ID ?? "").trim()),
    D1_CLIENT_SECRET: Boolean((env.D1_CLIENT_SECRET ?? "").trim()),
    D1_CLIENT_CMS: Boolean((env.D1_CLIENT_CMS ?? "").trim()),
    GATEWAY_API_KEY: Boolean((env.GATEWAY_API_KEY ?? "").trim()),
    OAUTH_SIGNING_SECRET: Boolean((env.OAUTH_SIGNING_SECRET ?? "").trim()),
    OWNER_APPROVAL_KEY: Boolean((env.OWNER_APPROVAL_KEY ?? "").trim()),
  };
}
