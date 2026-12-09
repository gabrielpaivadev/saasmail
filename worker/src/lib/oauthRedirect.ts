/**
 * Allowlist for OAuth Dynamic Client Registration redirect URIs (RFC 7591).
 *
 * Registration is anonymous by design — MCP clients (Claude, ChatGPT/Copilot)
 * self-register on first connect and there is no way to pre-provision them —
 * so `redirect_uris` is the only thing preventing an attacker from registering
 * a client that receives the authorization code on their own domain
 * (consent phishing / code interception). An unchecked registry accepted any
 * https URL, nullifying that protection (pentest findings #19/#27).
 *
 * Mirrors `src/lib/oauthRedirect.js` in the `disparadorinteligente-workers`
 * repo so both deployments accept the same well-known MCP callbacks.
 */
const ALLOWED_REDIRECTS: ReadonlyArray<{
  origin: string;
  /** `null` means "any path on this origin" (first-party clients). */
  paths: readonly string[] | null;
}> = [
  {
    origin: "https://chatgpt.com",
    paths: ["/connector_platform_oauth_redirect", "/connector/oauth"],
  },
  {
    origin: "https://chat.openai.com",
    paths: ["/connector_platform_oauth_redirect", "/connector/oauth"],
  },
  { origin: "https://claude.ai", paths: ["/api/mcp/auth_callback"] },
  { origin: "https://claude.com", paths: ["/api/mcp/auth_callback"] },
  // This instance's own web UI (saasmail's panel). Requests originating from
  // the same deployment are first-party; the runtime `BASE_URL` origin is also
  // accepted by `isAllowedRedirectUri`, so forks/staging work without edits.
  {
    origin: "https://webmail.disparadorinteligente.com.br",
    paths: null,
  },
];

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Bound on registered URIs, so one registration cannot fill the row. */
export const MAX_REDIRECT_URIS = 10;

function originOf(value: string): string | null {
  try {
    const url = new URL(value);
    return url.origin === "null" ? null : url.origin;
  } catch {
    return null;
  }
}

/**
 * True when `uri` is a redirect destination this deployment may hand an
 * authorization code to.
 *
 * Rules:
 * - local development: `http` on loopback (`localhost`, `127.0.0.1`, `[::1]`)
 *   on any port, since the MCP client picks the port at runtime;
 * - everything else: `https` on an allowlisted origin, path included;
 * - the instance's own origin (`instanceOrigin`, normally `BASE_URL`) is
 *   trusted on any path, so first-party callers keep working on forks.
 *
 * Credentials (`user:pass@`) and fragments are rejected: neither can be part
 * of a legitimate OAuth callback and both are classic trust-confusion tricks.
 */
export function isAllowedRedirectUri(
  uri: unknown,
  instanceOrigin?: string,
): boolean {
  if (typeof uri !== "string" || uri.trim() === "") return false;

  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }

  if (parsed.username || parsed.password || parsed.hash) return false;

  if (parsed.protocol === "http:" && LOCAL_HOSTS.has(parsed.hostname)) {
    return true;
  }
  if (parsed.protocol !== "https:") return false;

  const ownOrigin = instanceOrigin ? originOf(instanceOrigin) : null;
  if (ownOrigin && parsed.origin === ownOrigin) return true;

  const rule = ALLOWED_REDIRECTS.find((item) => item.origin === parsed.origin);
  if (!rule) return false;

  return rule.paths === null || rule.paths.includes(parsed.pathname);
}

/**
 * Identity scopes that carry no capability — safe for any client.
 * (`email` here is the OIDC claim scope; the MCP capability scopes are the
 * `email:read`/`email:send`/`email:manage` triple in auth/scopes.ts.)
 */
export const PUBLIC_OAUTH_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
] as const;

/**
 * Everything a dynamically registered client may ask for: the public identity
 * scopes plus the MCP capability scopes. Unknown scopes are rejected rather
 * than silently dropped, so a client cannot end up believing it holds a scope
 * the provider will never grant.
 */
export const REGISTRABLE_SCOPES = [
  ...PUBLIC_OAUTH_SCOPES,
  "email:read",
  "email:send",
  "email:manage",
] as const;

/**
 * Scopes granted when a registration request omits `scope` entirely.
 *
 * Deliberately capability-free: the `email:*` scopes stay an explicit request
 * (the MCP SDK sends `scope` taken from the protected-resource metadata), so an
 * anonymous registration cannot come back holding mail capabilities it never
 * asked for — which was exactly what the pentest saw (findings #19/#27).
 *
 * They cannot simply be dropped from `REGISTRABLE_SCOPES`: the provider
 * validates the scopes requested at `/oauth2/authorize` against the client's
 * registered scopes, so removing them would break Claude/Copilot connectors.
 * A registered scope is only an upper bound — nothing is granted until a user
 * logs in and consents.
 */
export const DEFAULT_REGISTRATION_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
] as const;

export interface ClientRegistrationError {
  /** RFC 7591 §3.2.2 error code. */
  error: string;
  description: string;
}

/**
 * Validates a parsed RFC 7591 registration body against the allowlist.
 *
 * Returns `null` when the body is acceptable, otherwise the RFC 7591 error to
 * answer with. Deliberately does not echo the offending URI back: the caller
 * already knows what it sent, and not reflecting it keeps attacker input out of
 * the response body.
 */
export function validateClientRegistration(
  body: unknown,
  instanceOrigin?: string,
): ClientRegistrationError | null {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return {
      error: "invalid_client_metadata",
      description: "Registration body must be a JSON object.",
    };
  }

  const { redirect_uris: redirectUris, scope } = body as {
    redirect_uris?: unknown;
    scope?: unknown;
  };

  if (redirectUris !== undefined) {
    if (!Array.isArray(redirectUris) || redirectUris.length === 0) {
      return {
        error: "invalid_redirect_uri",
        description: "redirect_uris must be a non-empty array of strings.",
      };
    }
    if (redirectUris.length > MAX_REDIRECT_URIS) {
      return {
        error: "invalid_redirect_uri",
        description: `A client may register at most ${MAX_REDIRECT_URIS} redirect URIs.`,
      };
    }
    for (const uri of redirectUris) {
      if (!isAllowedRedirectUri(uri, instanceOrigin)) {
        return {
          error: "invalid_redirect_uri",
          description:
            "redirect_uri is not an allowed OAuth callback for this instance.",
        };
      }
    }
  }

  if (scope !== undefined) {
    if (typeof scope !== "string") {
      return {
        error: "invalid_client_metadata",
        description: "scope must be a space-delimited string.",
      };
    }
    const unknown = scope
      .split(/\s+/)
      .filter(Boolean)
      .filter((s) => !(REGISTRABLE_SCOPES as readonly string[]).includes(s));
    if (unknown.length > 0) {
      return {
        error: "invalid_scope",
        description:
          "The registration requests a scope this provider cannot grant.",
      };
    }
  }

  return null;
}
