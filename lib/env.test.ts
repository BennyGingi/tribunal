import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * These tests use dynamic import so that lib/env.ts is evaluated only after
 * process.env is stubbed. A static import would run the boot-time
 * `parseEnv(process.env)` before the stubs are in place.
 */

const VALID = {
  DATABASE_URL: "postgresql://user:pass@localhost:5432/tribunal",
  AUTH_SECRET: "x".repeat(32),
  NODE_ENV: "test",
} as const;

beforeEach(() => {
  vi.resetModules();
  vi.stubEnv("DATABASE_URL", VALID.DATABASE_URL);
  vi.stubEnv("AUTH_SECRET", VALID.AUTH_SECRET);
  vi.stubEnv("NODE_ENV", VALID.NODE_ENV);
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("env boot validation", () => {
  it("accepts a valid environment and leaves optional GitHub vars undefined", async () => {
    const { env } = await import("./env");
    expect(env.DATABASE_URL).toBe(VALID.DATABASE_URL);
    expect(env.AUTH_SECRET).toBe(VALID.AUTH_SECRET);
    expect(env.NODE_ENV).toBe("test");
    expect(env.AUTH_GITHUB_ID).toBeUndefined();
    expect(env.AUTH_GITHUB_SECRET).toBeUndefined();
  });

  it("treats empty optional vars as absent (demo-login-only dev)", async () => {
    const { parseEnv } = await import("./env");
    const env = parseEnv({ ...VALID, AUTH_GITHUB_ID: "", AUTH_GITHUB_SECRET: "" });
    expect(env.AUTH_GITHUB_ID).toBeUndefined();
    expect(env.AUTH_GITHUB_SECRET).toBeUndefined();
  });

  it("throws at import time when the environment is invalid", async () => {
    vi.stubEnv("DATABASE_URL", "");
    vi.stubEnv("AUTH_SECRET", "");
    await expect(import("./env")).rejects.toThrow(/Invalid environment variables/);
  });

  it("throws when a required var is missing", async () => {
    const { parseEnv } = await import("./env");
    // DATABASE_URL absent.
    expect(() => parseEnv({ AUTH_SECRET: "x".repeat(32) })).toThrow(/DATABASE_URL/);
  });

  it("lists every failing var at once, not just the first", async () => {
    const { parseEnv } = await import("./env");
    let message = "";
    try {
      parseEnv({});
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/DATABASE_URL/);
    expect(message).toMatch(/AUTH_SECRET/);
  });

  it("never echoes a variable's value in the error message", async () => {
    const { parseEnv } = await import("./env");
    const badUrl = "definitely-not-a-url-SENTINEL";
    const shortSecret = "too-short-secret-SENTINEL";
    let message = "";
    try {
      parseEnv({ DATABASE_URL: badUrl, AUTH_SECRET: shortSecret });
    } catch (error) {
      message = (error as Error).message;
    }
    // Names present...
    expect(message).toMatch(/DATABASE_URL/);
    expect(message).toMatch(/AUTH_SECRET/);
    // ...but never the offending values.
    expect(message).not.toContain(badUrl);
    expect(message).not.toContain(shortSecret);
  });
});
