import { OpenAPIHono, createRoute, z } from "@hono/zod-openapi";
import { sql } from "drizzle-orm";
import { users } from "../db/auth.schema";
import { publicAuthFailure } from "../lib/public-error";
import { createAuth } from "../auth";
import { setupCodeRequired, verifySetupCode } from "../lib/setup-code";
import { json200Response } from "../lib/helpers";
import type { Variables } from "../variables";

export const setupRouter = new OpenAPIHono<{
  Bindings: CloudflareBindings;
  Variables: Variables;
}>();

const StatusSchema = z.object({
  setupRequired: z.boolean(),
  /** The first admin must present the one-time setup code. */
  codeRequired: z.boolean(),
});

const MigrationRequiredSchema = z.object({
  error: z.string(),
  code: z.literal("DATABASE_MIGRATION_REQUIRED"),
  command: z.literal("yarn db:migrate:prod"),
});

const MIGRATION_REQUIRED_RESPONSE = {
  error:
    "Database migrations have not been applied yet. Run `yarn db:migrate:prod` to create the production D1 tables, or run `yarn saasmail install --resume` to continue setup, then reload saasmail.",
  code: "DATABASE_MIGRATION_REQUIRED",
  command: "yarn db:migrate:prod",
} as const;

function isMissingUsersTableError(err: unknown): boolean {
  let current: unknown = err;
  while (current instanceof Error) {
    if (current.message.includes("no such table: users")) return true;
    current = current.cause;
  }
  return String(current).includes("no such table: users");
}

const SetupRequestSchema = z.object({
  name: z.string().min(1).max(100),
  email: z.string().email(),
  password: z.string().min(8).max(128),
  /** The one-time setup code, when the instance has one. */
  code: z.string().max(200).optional(),
});

const SetupResponseSchema = z.object({
  success: z.boolean(),
});

const ErrorSchema = z.object({
  error: z.string(),
});

async function countUsers(db: Variables["db"]): Promise<number> {
  const result = await db.select({ count: sql<number>`COUNT(*)` }).from(users);
  return result[0]?.count ?? 0;
}

const statusRoute = createRoute({
  method: "get",
  path: "/status",
  tags: ["Setup"],
  description: `Check whether initial setup is required (no users exist).

While the instance is unconfigured (zero users) this answers anonymously, because the login page must send the first visitor to /onboarding and there is no admin session to authenticate with yet. Once at least one user exists the instance is configured and the answer is admin-only: the setup state is reconnaissance material (pentest #28) that needs no public airing.`,
  responses: {
    ...json200Response(StatusSchema, "Setup status"),
    401: {
      description:
        "Setup already completed and the caller has no session (the instance's state is not disclosed to anonymous callers)",
      content: { "application/json": { schema: ErrorSchema } },
    },
    403: {
      description: "Setup already completed and the caller is not an admin",
      content: { "application/json": { schema: ErrorSchema } },
    },
    503: {
      description: "Database migrations have not been applied",
      content: { "application/json": { schema: MigrationRequiredSchema } },
    },
  },
});

setupRouter.openapi(statusRoute, async (c) => {
  const db = c.get("db");

  let count: number;
  try {
    count = await countUsers(db);
  } catch (err) {
    if (isMissingUsersTableError(err)) {
      return c.json(MIGRATION_REQUIRED_RESPONSE, 503);
    }
    throw err;
  }

  // Bootstrap stays open — see the route description. A missing `users` table
  // also means "not set up yet" and is handled above.
  if (count === 0) {
    return c.json(
      { setupRequired: true, codeRequired: setupCodeRequired(c.env) },
      200,
    );
  }

  const session = await createAuth(c.env)
    .api.getSession({ headers: c.req.raw.headers })
    .catch(() => null);
  if (!session) return c.json({ error: "Unauthorized" }, 401);
  if (session.user.role !== "admin") {
    return c.json({ error: "Forbidden" }, 403);
  }
  return c.json({ setupRequired: false, codeRequired: false }, 200);
});

const createRouteDef = createRoute({
  method: "post",
  path: "/",
  tags: ["Setup"],
  description:
    "Create the first administrator user. Only available when no users exist.",
  request: {
    body: {
      content: {
        "application/json": {
          schema: SetupRequestSchema,
        },
      },
    },
  },
  responses: {
    ...json200Response(SetupResponseSchema, "First user created"),
    403: {
      description:
        "Setup has already been completed, or the setup code is missing or wrong",
      content: { "application/json": { schema: ErrorSchema } },
    },
    400: {
      description: "Invalid request",
      content: { "application/json": { schema: ErrorSchema } },
    },
    503: {
      description: "Database migrations have not been applied",
      content: { "application/json": { schema: MigrationRequiredSchema } },
    },
  },
});

setupRouter.openapi(createRouteDef, async (c) => {
  const db = c.get("db");

  // Guard: reject if any users already exist.
  let count: number;
  try {
    count = await countUsers(db);
  } catch (err) {
    if (isMissingUsersTableError(err)) {
      return c.json(MIGRATION_REQUIRED_RESPONSE, 503);
    }
    throw err;
  }
  if (count > 0) {
    return c.json({ error: "Setup has already been completed" }, 403);
  }

  const { name, email, password, code } = c.req.valid("json");
  if (!(await verifySetupCode(c.env, code))) {
    return c.json({ error: "The setup code is missing or wrong." }, 403);
  }

  const auth = createAuth(c.env);

  try {
    await auth.api.createUser({
      body: { name, email, password, role: "admin" },
    });
  } catch (err) {
    // Public route, same rule as the invite acceptance — and the same code,
    // so the two cannot drift. See lib/public-error.ts.
    const failure = publicAuthFailure(err, "Signup failed. Please try again.");
    if (failure.internal !== null) {
      console.error(`[setup] admin creation failed: ${failure.internal}`);
    }
    return c.json({ error: failure.body }, 400);
  }

  return c.json({ success: true }, 200);
});
