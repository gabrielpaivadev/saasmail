import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { applyMigrations, cleanDb, getDb } from "./helpers";
import { oauthClients } from "../db/auth.schema";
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

  it("does not hand out email:* capability scopes when the request asks for none", async () => {
    const res = await register(["https://chatgpt.com/connector/oauth"]);
    expect([200, 201]).toContain(res.status);

    const body = (await res.json()) as { scope?: string };
    const scopes = (body.scope ?? "").split(/\s+/).filter(Boolean);

    // The pentest saw the anonymous registration come back holding the full
    // mail capability set without asking for it (findings #19/#27).
    expect(scopes).not.toContain("email:read");
    expect(scopes).not.toContain("email:send");
    expect(scopes).not.toContain("email:manage");
    expect(scopes).toEqual(
      expect.arrayContaining(["openid", "profile", "email", "offline_access"]),
    );
  });

  it("keeps explicitly requested MCP capability scopes working", async () => {
    // Claude/Copilot request these from the protected-resource metadata; the
    // provider validates authorize-time scopes against the client's registered
    // scopes, so dropping them here would break the connectors.
    const res = await register(
      ["https://claude.ai/api/mcp/auth_callback"],
      "openid email:read email:send email:manage offline_access",
    );
    expect([200, 201]).toContain(res.status);

    const body = (await res.json()) as { scope?: string };
    expect(body.scope).toBe(
      "openid email:read email:send email:manage offline_access",
    );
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
