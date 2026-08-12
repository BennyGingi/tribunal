/**
 * Per-source token-bucket rate limiter. The worker consults this before it hits
 * a source, so no single upstream is drained past its free-tier quota. Keyed on
 * source id and configurable per source.
 *
 * This is a separate concern from the sign-in limiter in lib/auth/rate-limit.ts
 * (that one is a sliding window on the auth POST, keyed by IP), but it reuses
 * that module's Upstash client construction via `createRedisFromEnv` rather than
 * duplicating the Redis setup.
 *
 * Two backends behind one interface, mirroring the sign-in limiter:
 *  - Upstash token bucket when Redis is configured — a shared store, correct
 *    across serverless instances.
 *  - An in-memory token bucket fallback otherwise — per-instance only, so it
 *    cannot enforce a global quota in a multi-instance deployment. It exists so
 *    local dev and tests work without Redis; the sign-in limiter already emits
 *    the startup warning about the missing Upstash config.
 */

import { Ratelimit } from "@upstash/ratelimit";
import type { Redis } from "@upstash/redis";
import {
  createRedisFromEnv,
  FAILOPEN_WARNING,
  type RateLimitResult,
} from "@/lib/auth/rate-limit";
import { sourceById } from "./registry";
import type { TokenBucketConfig } from "./types";

/**
 * Fallback quota for a source that does not declare its own. Deliberately
 * conservative; real per-source quotas are set on each adapter and re-verified
 * at Phase 2 (BUILD-PLAN §12).
 */
export const DEFAULT_SOURCE_RATE_LIMIT: TokenBucketConfig = {
  refillRate: 1,
  intervalMs: 6_000,
  capacity: 4,
};

/** Consulted by the worker before each source call. */
export interface SourceRateLimiter {
  /** Consume one token for `sourceId`. `ok: false` means the worker should back off. */
  take(sourceId: string): Promise<RateLimitResult>;
}

interface SourceRateLimiterDeps {
  /** Resolve the token-bucket config for a source id. */
  configFor: (sourceId: string) => TokenBucketConfig;
  /** Shared Redis client, or null to use the in-memory fallback. */
  redis?: Redis | null;
  /** Clock, injectable for the in-memory backend in tests. */
  now?: () => number;
}

/**
 * Build a per-source limiter. Uses the Upstash backend when a Redis client is
 * supplied, otherwise the in-memory token bucket.
 */
export function createSourceRateLimiter(deps: SourceRateLimiterDeps): SourceRateLimiter {
  return deps.redis
    ? createUpstashSourceLimiter(deps.redis, deps.configFor)
    : createInMemorySourceLimiter(deps.configFor, deps.now ?? Date.now);
}

/** One Upstash `Ratelimit` per source id (each carries that source's config). */
function createUpstashSourceLimiter(
  redis: Redis,
  configFor: (sourceId: string) => TokenBucketConfig,
): SourceRateLimiter {
  const limiters = new Map<string, Ratelimit>();

  function forSource(sourceId: string): Ratelimit {
    let rl = limiters.get(sourceId);
    if (!rl) {
      const cfg = configFor(sourceId);
      rl = new Ratelimit({
        redis,
        limiter: Ratelimit.tokenBucket(cfg.refillRate, `${cfg.intervalMs} ms`, cfg.capacity),
        prefix: `tribunal:intel:${sourceId}`,
        analytics: false,
      });
      limiters.set(sourceId, rl);
    }
    return rl;
  }

  // Fail open on backend error, warning once per instance. A per-source limiter
  // outage must never stop enrichment — the worker should still reach the source
  // rather than have a Redis error abort the job (mirrors the sign-in and enrich
  // limiters). The source's own upstream quota is the backstop if we overshoot.
  let warned = false;
  return {
    async take(sourceId) {
      try {
        const { success, remaining, reset } = await forSource(sourceId).limit(sourceId);
        return { ok: success, remaining, resetAt: reset };
      } catch (error) {
        if (!warned) {
          warned = true;
          // Log only the message — never the error object, which can carry the
          // token (see CLAUDE.md: secrets stay off the log line).
          console.warn(FAILOPEN_WARNING, error instanceof Error ? error.message : error);
        }
        const cfg = configFor(sourceId);
        return { ok: true, remaining: cfg.capacity, resetAt: Date.now() };
      }
    },
  };
}

interface Bucket {
  /** Fractional tokens available. */
  tokens: number;
  /** Timestamp of the last refill. */
  last: number;
}

/**
 * In-memory token bucket. Deterministic given the injected `now`. Refills
 * continuously (fractional tokens) so a token becomes available exactly
 * `intervalMs / refillRate` after it was consumed.
 */
function createInMemorySourceLimiter(
  configFor: (sourceId: string) => TokenBucketConfig,
  now: () => number,
): SourceRateLimiter {
  const buckets = new Map<string, Bucket>();

  return {
    take(sourceId) {
      const cfg = configFor(sourceId);
      const t = now();
      let bucket = buckets.get(sourceId);
      if (!bucket) {
        bucket = { tokens: cfg.capacity, last: t };
        buckets.set(sourceId, bucket);
      } else {
        const refilled = ((t - bucket.last) / cfg.intervalMs) * cfg.refillRate;
        bucket.tokens = Math.min(cfg.capacity, bucket.tokens + refilled);
        bucket.last = t;
      }

      const msPerToken = cfg.intervalMs / cfg.refillRate;
      if (bucket.tokens >= 1) {
        bucket.tokens -= 1;
        // Next token (toward capacity) lands msPerToken from now, unless full.
        const resetAt = bucket.tokens >= cfg.capacity ? t : t + Math.ceil(msPerToken);
        return Promise.resolve({ ok: true, remaining: Math.floor(bucket.tokens), resetAt });
      }

      const waitMs = (1 - bucket.tokens) * msPerToken;
      return Promise.resolve({ ok: false, remaining: 0, resetAt: t + Math.ceil(waitMs) });
    },
  };
}

/** The token-bucket config for a source: its own declaration, or the default. */
export function sourceRateLimitConfig(sourceId: string): TokenBucketConfig {
  return sourceById(sourceId)?.rateLimit ?? DEFAULT_SOURCE_RATE_LIMIT;
}

/** Resolved once per runtime instance. */
let limiterSingleton: SourceRateLimiter | null = null;

/** The process-wide per-source limiter the worker consults. */
export function getSourceRateLimiter(): SourceRateLimiter {
  limiterSingleton ??= createSourceRateLimiter({
    configFor: sourceRateLimitConfig,
    redis: createRedisFromEnv(),
  });
  return limiterSingleton;
}
