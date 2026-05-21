import fs from "node:fs/promises";
import config from "@/config";
import logger from "@/logging";

const TOKEN_REFRESH_WINDOW_MS = 120_000;
const TOKEN_STALE_AFTER_FAILURE_MS = 30_000;
const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

type AnthropicWorkloadIdentityToken = {
  accessToken: string;
  expiresAtMs: number;
};

type AnthropicBearerTokenProvider = () => Promise<string>;

type AnthropicTokenExchangeResponse = {
  access_token?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  scope?: unknown;
};

let cachedToken: AnthropicWorkloadIdentityToken | null = null;

export function isAnthropicWorkloadIdentityFederationEnabled(): boolean {
  return config.llm.anthropic.workloadIdentityFederation.enabled;
}

export function getAnthropicWorkloadIdentityBearerTokenProvider(): AnthropicBearerTokenProvider {
  return async () => getAnthropicWorkloadIdentityBearerToken();
}

export function createAnthropicWorkloadIdentityFetch(
  baseFetch: typeof globalThis.fetch | undefined,
): typeof globalThis.fetch {
  return async (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set(
      "Authorization",
      `Bearer ${await getAnthropicWorkloadIdentityBearerToken()}`,
    );

    const fetchFn = baseFetch ?? globalThis.fetch;
    return fetchFn(input, {
      ...init,
      headers,
    });
  };
}

export function resetAnthropicWorkloadIdentityTokenCacheForTesting(): void {
  cachedToken = null;
}

async function getAnthropicWorkloadIdentityBearerToken(): Promise<string> {
  if (
    cachedToken &&
    cachedToken.expiresAtMs - Date.now() > TOKEN_REFRESH_WINDOW_MS
  ) {
    return cachedToken.accessToken;
  }

  try {
    cachedToken = await exchangeAnthropicWorkloadIdentityToken();
    return cachedToken.accessToken;
  } catch (error) {
    if (
      cachedToken &&
      cachedToken.expiresAtMs - Date.now() > TOKEN_STALE_AFTER_FAILURE_MS
    ) {
      logger.warn(
        {
          errorMessage: error instanceof Error ? error.message : String(error),
        },
        "Failed to refresh Anthropic workload identity token; using cached token",
      );
      return cachedToken.accessToken;
    }

    throw error;
  }
}

async function exchangeAnthropicWorkloadIdentityToken(): Promise<AnthropicWorkloadIdentityToken> {
  const wifConfig = config.llm.anthropic.workloadIdentityFederation;
  const assertion = await readIdentityToken();
  const body: Record<string, string> = {
    grant_type: JWT_BEARER_GRANT_TYPE,
    assertion,
    federation_rule_id: wifConfig.federationRuleId,
    organization_id: wifConfig.organizationId,
    service_account_id: wifConfig.serviceAccountId,
  };

  if (wifConfig.workspaceId) {
    body.workspace_id = wifConfig.workspaceId;
  }

  validateTokenExchangeRequest(body);

  const response = await fetch(`${getAnthropicBaseUrl()}/v1/oauth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const errorText = await response.text();
    logger.error(
      { status: response.status, error: errorText },
      "Failed to exchange Anthropic workload identity token",
    );
    throw new Error(
      `Failed to exchange Anthropic workload identity token: ${response.status}`,
    );
  }

  const tokenResponse =
    (await response.json()) as AnthropicTokenExchangeResponse;
  if (
    typeof tokenResponse.access_token !== "string" ||
    typeof tokenResponse.expires_in !== "number"
  ) {
    throw new Error("Anthropic workload identity token response is invalid");
  }

  return {
    accessToken: tokenResponse.access_token,
    expiresAtMs: Date.now() + tokenResponse.expires_in * 1000,
  };
}

async function readIdentityToken(): Promise<string> {
  const { identityToken, identityTokenFile } =
    config.llm.anthropic.workloadIdentityFederation;

  if (identityToken) {
    return identityToken;
  }

  if (identityTokenFile) {
    return (await fs.readFile(identityTokenFile, "utf-8")).trim();
  }

  return "";
}

function validateTokenExchangeRequest(body: Record<string, string>): void {
  const missingFields = [
    "assertion",
    "federation_rule_id",
    "organization_id",
    "service_account_id",
  ].filter((field) => !body[field]);

  if (missingFields.length > 0) {
    throw new Error(
      `Anthropic workload identity federation is missing required configuration: ${missingFields.join(", ")}`,
    );
  }
}

function getAnthropicBaseUrl(): string {
  return config.llm.anthropic.baseUrl.replace(/\/$/, "");
}
