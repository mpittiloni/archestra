import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const originalEnv = process.env;

describe("Anthropic Workload Identity Federation", () => {
  beforeEach(() => {
    vi.resetModules();
    process.env = {
      ...originalEnv,
      ARCHESTRA_DATABASE_URL: "file:anthropic-wif-test.sqlite",
      ARCHESTRA_ANTHROPIC_WORKLOAD_IDENTITY_FEDERATION_ENABLED: "true",
      ARCHESTRA_ANTHROPIC_FEDERATION_RULE_ID: "fdrl_test",
      ARCHESTRA_ANTHROPIC_ORGANIZATION_ID:
        "00000000-0000-0000-0000-000000000000",
      ARCHESTRA_ANTHROPIC_SERVICE_ACCOUNT_ID: "svac_test",
      ARCHESTRA_ANTHROPIC_WORKSPACE_ID: "wrkspc_test",
      ARCHESTRA_ANTHROPIC_IDENTITY_TOKEN: "oidc.jwt.assertion",
    };
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    process.env = originalEnv;
  });

  test("exchanges the configured identity token for an Anthropic bearer token", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: "sk-ant-oat01-test",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "workspace:developer",
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const { getAnthropicWorkloadIdentityBearerTokenProvider } = await import(
      "./anthropic-workload-identity"
    );

    const token = await getAnthropicWorkloadIdentityBearerTokenProvider()();

    expect(token).toBe("sk-ant-oat01-test");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0] as [
      string,
      RequestInit & { body: string },
    ];
    expect(url).toBe("https://api.anthropic.com/v1/oauth/token");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: "oidc.jwt.assertion",
      federation_rule_id: "fdrl_test",
      organization_id: "00000000-0000-0000-0000-000000000000",
      service_account_id: "svac_test",
      workspace_id: "wrkspc_test",
    });
  });

  test("reuses cached tokens until they enter the refresh window", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: "sk-ant-oat01-cached",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "workspace:developer",
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const { getAnthropicWorkloadIdentityBearerTokenProvider } = await import(
      "./anthropic-workload-identity"
    );
    const tokenProvider = getAnthropicWorkloadIdentityBearerTokenProvider();

    await expect(tokenProvider()).resolves.toBe("sk-ant-oat01-cached");
    await expect(tokenProvider()).resolves.toBe("sk-ant-oat01-cached");

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
