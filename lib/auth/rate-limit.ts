/**
 * Sign-in rate limiting.
 *
 * A fixed-window, in-memory limiter keyed by client IP, applied to the auth
 * sign-in POST in `proxy.ts`. It exists to blunt credential-stuffing and demo
 * button hammering before a request reaches the auth handler.
 *
 * Scope, stated honestly: this is per-runtime-instance memory. It is correct
 * and sufficient for a single edge isolate and for tests, but it does not
 * coordinate across instances. Phase 2 swaps the store for Upstash Redis
 * (BUILD-PLAN.md §8) without changing this module's signature. No new
 * dependency is pulled in now to keep Phase 0 lean.
 */

export interface RateLimitResult {
  ok: boolean;
  /** Requests remaining in the current window. */
  remaining: number;
  /** Epoch ms when the current window resets. */
  resetAt: number;
}

interface Window {
  count: number;
  resetAt: number;
}

const DEFAULT_LIMIT = 10;
const DEFAULT_WINDOW_MS = 60_000;

/** A limiter instance. Exported factory so tests get an isolated store. */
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

/** Process-wide limiter used by `proxy.ts`. */
const signInLimiter = createRateLimiter();

/** Convenience wrapper over the shared sign-in limiter. */
export function checkSignInRateLimit(key: string, now?: number): RateLimitResult {
  return signInLimiter(key, now);
}
