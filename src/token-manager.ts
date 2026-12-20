/**
 * Auth token manager mirroring d1-mcp-mint v1.0.7 behavior:
 * - OAuth2 client_credentials grant (application/x-www-form-urlencoded)
 * - In-memory cache per Worker isolate
 * - Auto-refresh 30 seconds before expiry
 * - Up to 3 attempts with exponential backoff + jitter
 * - HTTPS-only token URL enforcement
 * - Never logs secrets or raw access tokens
 */

const MAX_RETRIES = 3;
const REFRESH_BUFFER_MS = 30_000;
const DEFAULT_EXPIRES_IN_SECONDS = 300;
const DEFAULT_TIMEOUT_MS = 10_000;

export interface TokenManagerOptions {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  timeoutMs?: number;
}

interface CachedToken {
  accessToken: string;
  expiresAtMs: number;
}

export class TokenManager {
  private readonly tokenUrl: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly timeoutMs: number;
  private cache: CachedToken | null = null;

  constructor(options: TokenManagerOptions) {
    if (!options.tokenUrl.startsWith("https://")) {
      throw new Error("Token URL must use HTTPS");
    }
    this.tokenUrl = options.tokenUrl;
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async getToken(requestId?: string): Promise<string> {
    if (this.cache && this.now() < this.cache.expiresAtMs - REFRESH_BUFFER_MS) {
      return this.cache.accessToken;
    }
    return this.mintToken(requestId ?? crypto.randomUUID());
  }

  invalidate(): void {
    this.cache = null;
  }

  private async mintToken(requestId: string): Promise<string> {
    let lastErrorMessage = "unknown error";

    const tokenHost = (() => {
      try {
        return new URL(this.tokenUrl).host;
      } catch {
        return "invalid-url";
      }
    })();

    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        console.log(
          JSON.stringify({
            event: "token_mint_start",
            request_id: requestId,
            attempt: attempt + 1,
            token_host: tokenHost,
          })
        );

        const body = new URLSearchParams({
          grant_type: "client_credentials",
          client_id: this.clientId,
          client_secret: this.clientSecret,
        });

        const response = await this.fetchImpl(this.tokenUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Request-ID": requestId,
          },
          body: body.toString(),
          signal: controller.signal,
        });

        console.log(
          JSON.stringify({
            event: "token_mint_http_status",
            request_id: requestId,
            attempt: attempt + 1,
            status: response.status,
          })
        );

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        let data: Record<string, unknown>;
        try {
          data = (await response.json()) as Record<string, unknown>;
        } catch {
          throw new Error("invalid_json");
        }

        const accessToken =
          typeof data.access_token === "string" && data.access_token.trim().length > 0
            ? data.access_token
            : null;

        if (!accessToken) {
          const keys = Object.keys(data).join(", ");
          throw new Error(`missing_access_token (keys: ${keys})`);
        }

        const expiresIn =
          typeof data.expires_in === "number" && Number.isFinite(data.expires_in) && data.expires_in > 0
            ? data.expires_in
            : DEFAULT_EXPIRES_IN_SECONDS;

        this.cache = {
          accessToken,
          expiresAtMs: this.now() + expiresIn * 1000,
        };

        return accessToken;
      } catch (err) {
        const errName = err instanceof Error ? err.name : "Error";
        lastErrorMessage = err instanceof Error ? err.message : "token mint failure";
        const errorCategory = lastErrorMessage.startsWith("HTTP ")
          ? lastErrorMessage
          : lastErrorMessage === "invalid_json"
            ? "invalid_json"
            : lastErrorMessage.startsWith("missing_access_token")
              ? "missing_access_token"
              : /illegal invocation/i.test(lastErrorMessage)
                ? "illegal_invocation"
                : errName === "AbortError"
                  ? "timeout"
                  : "network_error";
        console.log(
          JSON.stringify({
            event: "token_mint_failure",
            request_id: requestId,
            attempt: attempt + 1,
            error_name: errName,
            error_category: errorCategory,
          })
        );
        if (attempt < MAX_RETRIES - 1) {
          const backoffMs = Math.pow(2, attempt) * 1000 + Math.random() * 1000;
          await this.sleep(backoffMs);
        }
      } finally {
        clearTimeout(timeoutId);
      }
    }

    throw new Error(
      `Failed to mint upstream access token after ${MAX_RETRIES} attempts (request_id=${requestId}, reason=${lastErrorMessage})`
    );
  }
}
