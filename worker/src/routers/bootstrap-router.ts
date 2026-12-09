import { OpenAPIHono, createRoute, z } from "@hono/zod-openapi";
import { inArray } from "drizzle-orm";
import { createAuth } from "../auth";
import { appSettings } from "../db/app-settings.schema";
import { resolveBrandName } from "../lib/brand-name";
import { json200Response } from "../lib/helpers";
import { isDevEnvironment } from "../lib/is-dev";
import type { Variables } from "../variables";

export const bootstrapRouter = new OpenAPIHono<{
  Bindings: CloudflareBindings;
  Variables: Variables;
}>();

const HealthSchema = z.object({
  status: z.literal("ok").openapi({ example: "ok" }),
});

const healthRoute = createRoute({
  method: "get",
  path: "/health",
  tags: ["Bootstrap"],
  description:
    "Liveness probe. No authentication required — safe for load balancers and uptime checks.",
  responses: {
    ...json200Response(HealthSchema, "Service is healthy"),
  },
});

bootstrapRouter.openapi(healthRoute, (c) => c.json({ status: "ok" as const }));

const ConfigSchema = z.object({
  brandName: z.string().openapi({
    description:
      'Instance display name from app settings. Defaults to "saasmail" when unset.',
    example: "saasmail",
  }),
  passkeyRequired: z.boolean().optional().openapi({
    description:
      "Whether session users must register a WebAuthn passkey before using the API. Always false in local dev. Omitted for anonymous callers.",
  }),
  webmcpEnabled: z.boolean().optional().openapi({
    description:
      "Whether the web UI registers WebMCP tools for in-page AI agents. Defaults to true; set app_settings key 'webmcp_enabled' to 'false' to disable. Omitted for anonymous callers.",
  }),
});

const configRoute = createRoute({
  method: "get",
  path: "/config",
  tags: ["Bootstrap"],
  description: `Runtime configuration consumed by the web UI on startup.

Anonymous callers receive only \`brandName\`, which the login page needs; the deployment's feature flags are returned exclusively to authenticated sessions. The split is deliberate: an unauthenticated response carrying \`passkeyRequired\`/\`webmcpEnabled\` fingerprints the deployment (prod vs demo, whether WebMCP is enabled) and was reported as information exposure in pentest finding #28.`,
  responses: {
    ...json200Response(ConfigSchema, "Runtime configuration"),
  },
});

bootstrapRouter.openapi(configRoute, async (c) => {
  const db = c.get("db");
  // One round-trip for both settings this route reads on every app load.
  const rows = await db
    .select({ key: appSettings.key, value: appSettings.value })
    .from(appSettings)
    .where(inArray(appSettings.key, ["brand_name", "webmcp_enabled"]));
  const brandName = resolveBrandName(
    rows.find((r) => r.key === "brand_name")?.value,
  );

  // Capability flags are only for logged-in callers (see the route
  // description). Skipped entirely when no cookie is present, so the login
  // page's anonymous load does not pay for a session lookup.
  if (!c.req.header("cookie")) return c.json({ brandName }, 200);

  const session = await createAuth(c.env)
    .api.getSession({ headers: c.req.raw.headers })
    .catch(() => null);
  if (!session) return c.json({ brandName }, 200);

  return c.json({
    brandName,
    passkeyRequired: !isDevEnvironment(c.env),
    webmcpEnabled:
      rows.find((r) => r.key === "webmcp_enabled")?.value !== "false",
  });
});
