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

/** Like `optionalString`, but requires a valid URL when present. */
const optionalUrl = z.preprocess(
  (value) => (value === "" ? undefined : value),
  z.url().optional(),
);

/** Server-only variables. Never bundled into client code. */
const serverSchema = z.object({
  DATABASE_URL: z.url(),
  AUTH_SECRET: z.string().min(32),
  // Optional so local dev works with demo login alone.
  AUTH_GITHUB_ID: optionalString,
  AUTH_GITHUB_SECRET: optionalString,
  // Upstash Redis for shared sign-in rate limiting (lib/auth/rate-limit.ts).
  // Optional: when either is absent the limiter falls back to per-instance
  // in-memory state and warns once at startup. Both must be set together to
  // enable the shared limiter.
  UPSTASH_REDIS_REST_URL: optionalUrl,
  UPSTASH_REDIS_REST_TOKEN: optionalString,
  // Intel source keys. Optional: a source with no key resolves `no_key` and the
  // demo still runs on the fixture tier. Server-side only, never client-exposed.
  VIRUSTOTAL_API_KEY: optionalString,
  ABUSEIPDB_API_KEY: optionalString,
  GREYNOISE_API_KEY: optionalString,
  // Shared secret for the Vercel Cron worker route. Optional so the app boots
  // without it, but the worker refuses every request when it is unset — so a
  // production deployment MUST set it (Vercel Cron sends it as the Authorization
  // bearer). Absent-means-locked is the safe default.
  CRON_SECRET: z.preprocess(
    (value) => (value === "" ? undefined : value),
    z.string().min(16).optional(),
  ),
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

/**
 * Build-time exception (see docs/DEPLOY.md and the CI workflow).
 *
 * `next build` imports server modules to compile them — including this one, via
 * `lib/db/client.ts` and `auth.ts`. Importing must not throw. But CI builds with
 * no `DATABASE_URL` and no `AUTH_SECRET`: the build compiles pages, it never
 * opens a database connection or mints a session, so those secrets are genuinely
 * absent and genuinely unneeded at that moment.
 *
 * Rather than smuggle a fake secret into the CI workflow (which would also mask a
 * real misconfiguration at deploy time), we relax validation for the build phase
 * only. Next sets `NEXT_PHASE=phase-production-build` while `next build` runs and
 * at no other time. During that phase we fill any *missing* required secret with
 * a syntactically valid placeholder so the schema passes and `neon(...)` can be
 * constructed (the Neon HTTP driver parses the URL but opens no socket until a
 * query runs, which never happens at build). Anything actually provided in the
 * environment still wins and is still validated.
 *
 * At runtime — dev server, `next start`, serverless invocation — `NEXT_PHASE` is
 * not this value, so validation is strict and boot still fails fast on a missing
 * or malformed variable. The fail-fast guarantee is preserved everywhere a real
 * request could be served.
 */
const BUILD_PHASE = process.env.NEXT_PHASE === "phase-production-build";

/** Valid-shaped stand-ins used only to satisfy the schema during `next build`. */
const BUILD_PLACEHOLDERS = {
  DATABASE_URL: "postgresql://build:build@localhost:5432/build",
  AUTH_SECRET: "build-time-placeholder-secret-000000000000",
} as const;

export const env: Env = BUILD_PHASE
  ? // Placeholders first so a real value in process.env overrides them.
    parseEnv({ ...BUILD_PLACEHOLDERS, ...process.env })
  : parseEnv(process.env);
