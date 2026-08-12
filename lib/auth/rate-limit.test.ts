import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createInMemoryLimiter,
  createRateLimiter,
  createUpstashLimiter,
  FAILOPEN_WARNING,
  FALLBACK_WARNING,
  resolveLimiter,
} from "@/lib/auth/rate-limit";

// A single shared mock for the Upstash sliding-window `.limit()`. Declared via
// vi.hoisted so the hoisted vi.mock factories below may reference it.
const { mockLimit } = vi.hoisted(() => ({ mockLimit: vi.fn() }));

vi.mock("@upstash/ratelimit", () => ({
  Ratelimit: Object.assign(
    vi.fn(function () {
      return { limit: mockLimit };
    }),
    { slidingWindow: vi.fn(() => "sliding-window-config") },
  ),
}));
vi.mock("@upstash/redis", () => ({
  Redis: vi.fn(function () {
    return {};
  }),
}));

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
});

describe("in-memory rate limiter (createRateLimiter)", () => {
  it("allows up to the limit, then blocks within the window", () => {
    const check = createRateLimiter({ limit: 3, windowMs: 1000 });
    const now = 1_000_000;
    expect(check("ip", now).ok).toBe(true);
    expect(check("ip", now).ok).toBe(true);
    expect(check("ip", now).ok).toBe(true);
    const blocked = check("ip", now);
    expect(blocked.ok).toBe(false);
    expect(blocked.remaining).toBe(0);
  });

  it("resets after the window elapses", () => {
    const check = createRateLimiter({ limit: 1, windowMs: 1000 });
    const now = 1_000_000;
    expect(check("ip", now).ok).toBe(true);
    expect(check("ip", now).ok).toBe(false);
    expect(check("ip", now + 1000).ok).toBe(true);
  });

  it("tracks each key independently", () => {
    const check = createRateLimiter({ limit: 1, windowMs: 1000 });
    const now = 1_000_000;
    expect(check("a", now).ok).toBe(true);
    expect(check("b", now).ok).toBe(true);
    expect(check("a", now).ok).toBe(false);
  });
});

describe("Upstash limiter (createUpstashLimiter)", () => {
  it("maps success/remaining/reset and allows, then blocks, then allows", async () => {
    mockLimit
      .mockResolvedValueOnce({ success: true, remaining: 9, reset: 111 })
      .mockResolvedValueOnce({ success: false, remaining: 0, reset: 222 })
      .mockResolvedValueOnce({ success: true, remaining: 9, reset: 333 });

    const limiter = createUpstashLimiter("https://redis.example", "token");

    expect(await limiter.limit("signin:1.2.3.4")).toEqual({
      ok: true,
      remaining: 9,
      resetAt: 111,
    });
    expect(await limiter.limit("signin:1.2.3.4")).toEqual({
      ok: false,
      remaining: 0,
      resetAt: 222,
    });
    expect(await limiter.limit("signin:1.2.3.4")).toEqual({
      ok: true,
      remaining: 9,
      resetAt: 333,
    });
    expect(mockLimit).toHaveBeenCalledTimes(3);
  });

  it("fails open (allows) and warns once when the backend errors", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    mockLimit.mockRejectedValue(
      new Error("NOPERM this user has no permissions to run the 'evalsha' command"),
    );

    const limiter = createUpstashLimiter("https://redis.example", "token");

    const first = await limiter.limit("signin:1.2.3.4");
    expect(first.ok).toBe(true);
    expect(first.remaining).toBeGreaterThan(0);
    expect(first.resetAt).toBeGreaterThan(Date.now());

    // Still fails open on subsequent errors, but warns only the first time.
    expect((await limiter.limit("signin:1.2.3.4")).ok).toBe(true);
    expect((await limiter.limit("signin:5.6.7.8")).ok).toBe(true);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(FAILOPEN_WARNING, expect.stringContaining("NOPERM"));

    warn.mockRestore();
  });
});

describe("backend selection (resolveLimiter)", () => {
  function deps() {
    return {
      createUpstash: vi.fn((): { limit: typeof mockLimit } => ({ limit: mockLimit })),
      createFallback: vi.fn((): { limit: typeof mockLimit } => ({ limit: mockLimit })),
      warn: vi.fn(),
    };
  }

  it("selects Upstash when both vars are present and does not warn", () => {
    const d = deps();
    resolveLimiter({ url: "https://redis.example", token: "token" }, d);
    expect(d.createUpstash).toHaveBeenCalledWith("https://redis.example", "token");
    expect(d.createFallback).not.toHaveBeenCalled();
    expect(d.warn).not.toHaveBeenCalled();
  });

  it("falls back and warns when the url is missing", () => {
    const d = deps();
    resolveLimiter({ url: undefined, token: "token" }, d);
    expect(d.createFallback).toHaveBeenCalledOnce();
    expect(d.createUpstash).not.toHaveBeenCalled();
    expect(d.warn).toHaveBeenCalledExactlyOnceWith(FALLBACK_WARNING);
  });

  it("falls back and warns when the token is missing", () => {
    const d = deps();
    resolveLimiter({ url: "https://redis.example", token: undefined }, d);
    expect(d.createFallback).toHaveBeenCalledOnce();
    expect(d.createUpstash).not.toHaveBeenCalled();
    expect(d.warn).toHaveBeenCalledExactlyOnceWith(FALLBACK_WARNING);
  });
});

describe("in-memory fallback (createInMemoryLimiter)", () => {
  it("allows up to the default limit, then blocks", async () => {
    const limiter = createInMemoryLimiter();
    for (let i = 0; i < 10; i += 1) {
      expect((await limiter.limit("signin:5.5.5.5")).ok).toBe(true);
    }
    expect((await limiter.limit("signin:5.5.5.5")).ok).toBe(false);
  });
});

describe("checkSignInRateLimit singleton", () => {
  it("warns exactly once across many calls when config is missing", async () => {
    vi.resetModules();
    vi.stubEnv("UPSTASH_REDIS_REST_URL", "");
    vi.stubEnv("UPSTASH_REDIS_REST_TOKEN", "");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    // Fresh import so the module-level singleton has not resolved yet.
    const mod = await import("@/lib/auth/rate-limit");
    const r1 = await mod.checkSignInRateLimit("signin:9.9.9.9");
    await mod.checkSignInRateLimit("signin:9.9.9.9");
    await mod.checkSignInRateLimit("signin:8.8.8.8");

    expect(r1.ok).toBe(true);
    expect(warn).toHaveBeenCalledExactlyOnceWith(FALLBACK_WARNING);
    warn.mockRestore();
  });
});
