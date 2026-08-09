import { describe, expect, it } from "vitest";
import { createRateLimiter } from "@/lib/auth/rate-limit";

describe("sign-in rate limiter", () => {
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
