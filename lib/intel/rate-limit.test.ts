import { afterEach, describe, expect, it, vi } from "vitest";
import type { Redis } from "@upstash/redis";
import { FAILOPEN_WARNING } from "@/lib/auth/rate-limit";
import {
  DEFAULT_SOURCE_RATE_LIMIT,
  createSourceRateLimiter,
  sourceRateLimitConfig,
} from "./rate-limit";
import type { TokenBucketConfig } from "./types";

// Shared mock for the Upstash token-bucket `.limit()`, referenced by the hoisted
// vi.mock factory below (mirrors lib/auth/rate-limit.test.ts).
const { mockLimit } = vi.hoisted(() => ({ mockLimit: vi.fn() }));

vi.mock("@upstash/ratelimit", () => ({
  Ratelimit: Object.assign(
    vi.fn(function () {
      return { limit: mockLimit };
    }),
    { tokenBucket: vi.fn(() => "token-bucket-config") },
  ),
}));

afterEach(() => {
  vi.clearAllMocks();
});

const config: TokenBucketConfig = { refillRate: 1, intervalMs: 1000, capacity: 3 };

describe("in-memory per-source token bucket", () => {
  it("allows a burst up to capacity, then denies", async () => {
    const limiter = createSourceRateLimiter({ configFor: () => config, now: () => 0 });

    for (let i = 0; i < 3; i++) {
      await expect(limiter.take("s")).resolves.toMatchObject({ ok: true });
    }
    await expect(limiter.take("s")).resolves.toMatchObject({ ok: false, remaining: 0 });
  });

  it("refills over time at refillRate per interval", async () => {
    let now = 0;
    const limiter = createSourceRateLimiter({ configFor: () => config, now: () => now });

    for (let i = 0; i < 3; i++) await limiter.take("s");
    await expect(limiter.take("s")).resolves.toMatchObject({ ok: false });

    // One interval => one token (refillRate 1 per 1000ms).
    now = 1000;
    await expect(limiter.take("s")).resolves.toMatchObject({ ok: true });
    await expect(limiter.take("s")).resolves.toMatchObject({ ok: false });
  });

  it("keys buckets independently per source id", async () => {
    const limiter = createSourceRateLimiter({ configFor: () => config, now: () => 0 });

    for (let i = 0; i < 3; i++) await limiter.take("a");
    await expect(limiter.take("a")).resolves.toMatchObject({ ok: false });
    // A different source has its own full bucket.
    await expect(limiter.take("b")).resolves.toMatchObject({ ok: true });
  });

  it("reports a resetAt in the future when denied", async () => {
    const now = 5000;
    const limiter = createSourceRateLimiter({ configFor: () => config, now: () => now });
    for (let i = 0; i < 3; i++) await limiter.take("s");
    const denied = await limiter.take("s");
    expect(denied.ok).toBe(false);
    expect(denied.resetAt).toBeGreaterThan(now);
  });
});

describe("Upstash per-source limiter fail-open", () => {
  // A truthy Redis selects the Upstash backend; the mocked Ratelimit ignores it.
  const fakeRedis = {} as Redis;

  it("fails open (allows) and warns once when the backend errors", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    mockLimit.mockRejectedValue(
      new Error("NOPERM this user has no permissions to run the 'evalsha' command"),
    );

    const limiter = createSourceRateLimiter({ configFor: () => config, redis: fakeRedis });

    const first = await limiter.take("s");
    expect(first.ok).toBe(true);
    expect(first.remaining).toBe(config.capacity);

    // Still fails open on further errors, and across sources, warning only once.
    await expect(limiter.take("s")).resolves.toMatchObject({ ok: true });
    await expect(limiter.take("other")).resolves.toMatchObject({ ok: true });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(FAILOPEN_WARNING, expect.stringContaining("NOPERM"));

    warn.mockRestore();
  });
});

describe("sourceRateLimitConfig", () => {
  it("falls back to the default for an unregistered source", () => {
    expect(sourceRateLimitConfig("unknown")).toEqual(DEFAULT_SOURCE_RATE_LIMIT);
  });
});
