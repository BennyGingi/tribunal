import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

/**
 * Sign-in rate limiting.
 *
 * Applied to the auth sign-in POST in `proxy.ts`, keyed by client IP, to blunt
 * credential-stuffing and demo-button hammering before a request reaches the
 * auth handler.
 *
 * Two backends behind one interface:
 *
 *  - Upstash Redis (`@upstash/ratelimit` sliding window) when
 *    `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are both set. This
 *    is a shared store, so the limit is coordinated across every serverless
 *    instance — the only correct behaviour in production.
 *  - An in-memory fallback when either variable is absent. It is per-runtime-
 *    instance and does NOT coordinate across instances, so it cannot enforce a
 *    global limit in a multi-instance deployment. When it is selected we emit a
 *    single, explicit startup warning rather than degrading silently.
 *
 * `resolveLimiter` is a pure function of its injected dependencies so the
 * selection logic, the fallback, and the warning are unit-testable without any
 * real network or module-level env reads.
 */

export interface RateLimitResult {
  ok: boolean;
  /** Requests remaining in the current window. */
  remaining: number;
  /** Epoch ms when the current window resets. */
  resetAt: number;
}

/** Common shape both backends resolve to. */
export interface AsyncLimiter {
  limit(key: string): Promise<RateLimitResult>;
}

interface Window {
  count: number;
  resetAt: number;
}

const DEFAULT_LIMIT = 10;
const DEFAULT_WINDOW_MS = 60_000;

/**
 * In-memory fixed-window limiter. Exported factory so tests (and the fallback
 * path) get an isolated store. Synchronous and deterministic via the `now`
 * argument.
 */
export function createRateLimiter(options?: { limit?: number; windowMs?: number }) {
  const limit = options?.limit ?? DEFAULT_LIMIT;
  const windowMs = options?.windowMs ?? DEFAULT_WINDOW_MS;
  const store = new Map<string, Window>();

  return function check(key: string, now: number = Date.now()): RateLimitResult {
    const existing = store.get(key);
    if (!existing || now >= existing.resetAt) {
      const resetAt = now + windowMs;
      store.set(key, { count: 1, resetAt });
      return { ok: true, remaining: limit - 1, resetAt };
    }

    if (existing.count >= limit) {
      return { ok: false, remaining: 0, resetAt: existing.resetAt };
    }

    existing.count += 1;
    return { ok: true, remaining: limit - existing.count, resetAt: existing.resetAt };
  };
}

/** Adapt the in-memory limiter to the async interface for the fallback path. */
export function createInMemoryLimiter(): AsyncLimiter {
  const check = createRateLimiter();
  return {
    limit(key: string): Promise<RateLimitResult> {
      return Promise.resolve(check(key));
    },
  };
}

/**
 * Build a Redis client from operator-configured env, or `null` when either
 * variable is absent. Exported so other subsystems (the intel per-source
 * limiter in lib/intel/rate-limit.ts) reuse the same client construction rather
 * than duplicating the Upstash setup. `env` is injectable for tests.
 */
export function createRedisFromEnv(
  env: Record<string, string | undefined> = process.env,
): Redis | null {
  const url = env.UPSTASH_REDIS_REST_URL;
  const token = env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? new Redis({ url, token }) : null;
}

/**
 * Build an Upstash-backed sliding-window limiter. Kept in its own function so it
 * is the single place the SDK is touched; `resolveLimiter` injects it and tests
 * mock the two modules it imports.
 */
export function createUpstashLimiter(url: string, token: string): AsyncLimiter {
  // Upstash speaks to Redis over its own HTTPS REST client. That does not go
  // through lib/net/safe-fetch: safe-fetch is an SSRF control for
  // *user-influenced* URLs, whereas this endpoint is operator-configured infra
  // (the same reasoning that exempts the Neon driver).
  const ratelimit = new Ratelimit({
    redis: new Redis({ url, token }),
    limiter: Ratelimit.slidingWindow(DEFAULT_LIMIT, `${DEFAULT_WINDOW_MS} ms`),
    prefix: "tribunal:signin",
    analytics: false,
  });

  // Fail open on backend error, warning once. `warned` is per-limiter-instance
  // state; the runtime singleton makes it fire once per process.
  let warned = false;
  return {
    async limit(key: string): Promise<RateLimitResult> {
      try {
        const { success, remaining, reset } = await ratelimit.limit(key);
        return { ok: success, remaining, resetAt: reset };
      } catch (error) {
        if (!warned) {
          warned = true;
          // Log only the message — the error object can carry request details;
          // never the token. Secrets stay off the log line (see CLAUDE.md).
          console.warn(FAILOPEN_WARNING, error instanceof Error ? error.message : error);
        }
        return { ok: true, remaining: DEFAULT_LIMIT, resetAt: Date.now() + DEFAULT_WINDOW_MS };
      }
    },
  };
}

/**
 * Warning emitted when the Upstash backend is unreachable or errors and the
 * limiter fails OPEN — see `createUpstashLimiter`. A limiter that 500s the
 * endpoint it is meant to protect is worse than no limiter, so we allow the
 * request and warn once rather than propagate the error.
 */
export const FAILOPEN_WARNING =
  "[rate-limit] The shared Upstash limiter is unreachable or errored; failing " +
  "OPEN (allowing requests) so a limiter outage cannot take down the endpoint " +
  "it protects. Requests are unthrottled until the backend recovers.";

/** The one warning we emit when falling back, so the operator is never guessing. */
export const FALLBACK_WARNING =
  "[rate-limit] UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN are not set. " +
  "Sign-in rate limiting is using the in-memory fallback, which is per-instance " +
  "only and NOT effective across serverless instances in production. Set both " +
  "variables to enable the shared Upstash limiter.";

interface ResolveDeps {
  createUpstash: (url: string, token: string) => AsyncLimiter;
  createFallback: () => AsyncLimiter;
  warn: (message: string) => void;
}

/**
 * Choose a backend. Pure: given the same env and deps it makes the same choice
 * and emits the warning exactly when (and only when) it falls back. It warns on
 * every call it falls back on — the "exactly once" guarantee at runtime comes
 * from the memoised singleton below, which resolves at most once per instance.
 */
export function resolveLimiter(
  config: { url: string | undefined; token: string | undefined },
  deps: ResolveDeps,
): AsyncLimiter {
  if (config.url && config.token) {
    return deps.createUpstash(config.url, config.token);
  }
  deps.warn(FALLBACK_WARNING);
  return deps.createFallback();
}

/** Resolved at most once per runtime instance — this memoisation is what makes the warning fire once. */
let limiterSingleton: AsyncLimiter | null = null;

function getLimiter(): AsyncLimiter {
  limiterSingleton ??= resolveLimiter(
    {
      url: process.env.UPSTASH_REDIS_REST_URL,
      token: process.env.UPSTASH_REDIS_REST_TOKEN,
    },
    {
      createUpstash: createUpstashLimiter,
      createFallback: createInMemoryLimiter,
      warn: (message) => console.warn(message),
    },
  );
  return limiterSingleton;
}

/**
 * Check the shared sign-in limiter for `key`. Async because the Upstash backend
 * is a network round-trip; the in-memory fallback resolves immediately.
 */
export function checkSignInRateLimit(key: string): Promise<RateLimitResult> {
  return getLimiter().limit(key);
}
