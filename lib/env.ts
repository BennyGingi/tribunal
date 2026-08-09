import { z } from "zod";

/**
 * Zod-validated environment. Imported for its side effect at boot: constructing
 * `env` runs `parseEnv(process.env)`, which throws if anything is missing or
 * invalid — failing fast rather than surfacing an undefined value deep in a
 * request handler.
 *
 * Two rules this module enforces (see CLAUDE.md):
 *  - Secrets never leave the server. This file reads server secrets and must
 *    not be imported from a client component. Only NEXT_PUBLIC_* vars belong in
 *    `clientSchema`, and only those are safe to reach the browser bundle.
 *  - A validation failure lists every offending variable at once, and names the
 *    variable only — never its value.
 */

/** Treat an empty string (common in copied .env files) as "not provided". */
const optionalString = z.preprocess(
  (value) => (value === "" ? undefined : value),
  z.string().min(1).optional(),
);

/** Server-only variables. Never bundled into client code. */
const serverSchema = z.object({
  DATABASE_URL: z.url(),
  AUTH_SECRET: z.string().min(32),
  // Optional so local dev works with demo login alone.
  AUTH_GITHUB_ID: optionalString,
  AUTH_GITHUB_SECRET: optionalString,
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
});

/** Client-exposed variables. Only NEXT_PUBLIC_* may live here. None yet. */
const clientSchema = z.object({});

type ServerEnv = z.infer<typeof serverSchema>;
// `clientSchema` is still validated below; it just contributes no keys yet.
// When a NEXT_PUBLIC_* var is added, widen this to `ServerEnv & ClientEnv`.
export type Env = ServerEnv;

/**
 * Validate an environment source. Exported for tests; the app uses `env` below.
 * Throws a single Error aggregating all failures. The message contains variable
 * names and reasons only — never the offending value.
 */
export function parseEnv(source: Record<string, unknown> = process.env): Env {
  const serverResult = serverSchema.safeParse(source);
  const clientResult = clientSchema.safeParse(source);

  if (!serverResult.success || !clientResult.success) {
    const issues = [
      ...(serverResult.success ? [] : serverResult.error.issues),
      ...(clientResult.success ? [] : clientResult.error.issues),
    ];
    const lines = issues.map((issue) => {
      const name = issue.path.length > 0 ? issue.path.join(".") : "(root)";
      // issue.message comes from built-in validators and never echoes the input.
      return `  - ${name}: ${issue.message}`;
    });
    throw new Error(`Invalid environment variables:\n${lines.join("\n")}`);
  }

  // clientResult.data has no keys yet; spread it in once NEXT_PUBLIC_* vars exist.
  return serverResult.data;
}

export const env: Env = parseEnv(process.env);
