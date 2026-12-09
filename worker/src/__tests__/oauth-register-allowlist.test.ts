import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyMigrations, cleanDb, getDb } from "./helpers";
import { oauthClients } from "../db/auth.schema";
import { REGISTRABLE_SCOPES } from "../lib/oauthRedirect";
import { json } from "./mcp-helpers";

/**
 * Pentest findings #19/#27: `/api/auth/oauth2/register` is open to anonymous
 * callers (MCP clients self-register), so the redirect URI allowlist enforced
 * by the guard in `worker/src/index.ts` is what keeps a client from delivering
 * authorization codes to an attacker.
 */

function register(redirectUris: string[], scope?: string) {
  return json("/api/auth/oauth2/register", {
    client_name: "Pentest Client",
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    ...(scope === undefined ? {} : { scope }),
  });
}

async function clientRows() {
  return getDb().select().from(oauthClients);
}

describe("dynamic client registration redirect allowlist", () => {
  beforeAll(async () => {
    await applyMigrations();
  });

  beforeEach(async () => {
    await cleanDb();
  });

  it("rejects an attacker-controlled redirect URI", async () => {
    const res = await register(["https://attacker.example/cb"]);

    expect(res.status).toBe(400);
    const body = (await res.json()) as {
      error: string;
      error_description: string;
    };
    expect(body.error).toBe("invalid_redirect_uri");
    expect(body.error_description).not.toContain("attacker.example");
    // Nothing may be persisted for a rejected registration.
    expect(await clientRows()).toHaveLength(0);
  });

  it("rejects hosts that merely look like the allowed ones", async () => {
    const lookalikes = [
      "https://chatgpt.com.attacker.example/connector/oauth",
      "https://evil-chatgpt.com/connector_platform_oauth_redirect",
      "https://chatgpt.com:8443/connector/oauth",
      "http://chatgpt.com/connector/oauth",
      "https://claude.ai.attacker.example/api/mcp/auth_callback",
      "https://claude.com.evil.example/api/mcp/auth_callback",
      "https://claude.ai/api/mcp/auth_callback/../../evil",
      "https://user:pass@chatgpt.com/connector/oauth",
      "https://chatgpt.com/connector/oauth#fragment",
      "openai://chatgpt.com/connector/oauth",
      "not-a-uri",
    ];

    for (const uri of lookalikes) {
      const res = await register([uri]);
      expect(res.status, uri).toBe(400);
      expect(((await res.json()) as { error: string }).error, uri).toBe(
        "invalid_redirect_uri",
      );
    }
    expect(await clientRows()).toHaveLength(0);
  });

  it("rejects a batch containing one bad URI", async () => {
    const res = await register([
      "https://claude.ai/api/mcp/auth_callback",
      "https://attacker.example/cb",
    ]);
    expect(res.status).toBe(400);
    expect(await clientRows()).toHaveLength(0);
  });

  it("accepts the known MCP callbacks and loopback development ports", async () => {
    const allowed = [
      "https://chatgpt.com/connector_platform_oauth_redirect",
      "https://chatgpt.com/connector/oauth",
      "https://chat.openai.com/connector_platform_oauth_redirect",
      "https://chat.openai.com/connector/oauth",
      "https://claude.ai/api/mcp/auth_callback",
      "https://claude.com/api/mcp/auth_callback",
      "http://localhost:4321/callback",
      "http://127.0.0.1:9999/callback",
    ];

    for (const uri of allowed) {
      const res = await register([uri], "openid email:read");
      expect([200, 201], uri).toContain(res.status);
      const body = (await res.json()) as { client_id?: string };
      expect(body.client_id, uri).toBeTruthy();
      await cleanDb();
    }
  });

  it("never widens a registration beyond the provider's capability catalog", async () => {
    const res = await register(["https://chatgpt.com/connector/oauth"]);
    expect([200, 201]).toContain(res.status);

    const body = (await res.json()) as { scope?: string };
    const scopes = (body.scope ?? "").split(/\s+/).filter(Boolean);

    // better-auth 1.7 stores the registration catalog as the client's scope and
    // ignores the requested `scope` for storage (it is only validated as a
    // subset), so the anonymous registration does come back holding the mail
    // capability set the pentest saw in findings #19/#27. That is an upper
    // bound, not a grant: the client still has to ask for those scopes at
    // /oauth2/authorize and a user has to consent. What must hold is that the
    // registration never exceeds the catalog the deployment advertises.
    expect([...scopes].sort()).toEqual([...REGISTRABLE_SCOPES].sort());
  });

  it("keeps explicitly requested MCP capability scopes working", async () => {
    // Claude/Copilot request these from the protected-resource metadata; the
    // provider validates authorize-time scopes against the client's registered
    // scopes, so dropping them here would break the connectors.
    const requested = [
      "openid",
      "email:read",
      "email:send",
      "email:manage",
      "offline_access",
    ];
    const res = await register(
      ["https://claude.ai/api/mcp/auth_callback"],
      requested.join(" "),
    );
    expect([200, 201]).toContain(res.status);

    const body = (await res.json()) as { scope?: string };
    const scopes = (body.scope ?? "").split(/\s+/).filter(Boolean);
    // Order comes from the provider's catalog, not from the request.
    expect(scopes).toEqual(expect.arrayContaining(requested));
  });

  it("rejects scopes outside the provider's catalog", async () => {
    const res = await register(
      ["https://claude.ai/api/mcp/auth_callback"],
      "openid admin:everything",
    );
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe(
      "invalid_scope",
    );
    expect(await clientRows()).toHaveLength(0);
  });
});
