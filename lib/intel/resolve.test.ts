import { describe, expect, it, vi } from "vitest";
import { can, type Viewer } from "@/lib/auth/authorize";
import { resolveIndicator, type KnownEnrichment, type ResolveStore } from "./resolve";
import type { ParsedIndicator } from "./parse";

/**
 * Spec for the resolver's tiering and the demo authorization gate. A fake
 * `ResolveStore` is injected so no database is touched; importing `resolve.ts`
 * loads no `env`/`db` code because the default store is only loaded lazily when
 * none is supplied.
 *
 * The registry supports three sources for an IP: virustotal, abuseipdb,
 * greynoise. These tests assert against that set.
 */

const IP: ParsedIndicator = { type: "ip", value: "203.0.113.10", original: "203.0.113.10" };
const ALL_SOURCES = ["virustotal", "abuseipdb", "greynoise"];

function cached(source: string): KnownEnrichment {
  return { source, status: "ok", tier: "cache", verdict: null };
}

function makeStore(over: Partial<ResolveStore> = {}): ResolveStore {
  return {
    upsertIndicator: vi.fn(async () => ({ id: "IND" })),
    freshEnrichments: vi.fn(async () => []),
    pendingJobSources: vi.fn(async () => []),
    enqueueJobs: vi.fn(async () => {}),
    currentVerdict: vi.fn(async () => null),
    ...over,
  };
}

// ---------------------------------------------------------------------------

describe("the authorization gate is the lib/auth decision", () => {
  it("only real accounts may create live jobs", () => {
    expect(can(null, "create_live_job")).toBe(false); // anonymous
    expect(can({ role: "demo" }, "create_live_job")).toBe(false);
    expect(can({ role: "user" }, "create_live_job")).toBe(true);
    expect(can({ role: "admin" }, "create_live_job")).toBe(true);
  });
});

describe("cache tier short-circuits enqueue", () => {
  it("enqueues nothing when every supporting source is already cached", async () => {
    const store = makeStore({
      freshEnrichments: vi.fn(async () => ALL_SOURCES.map(cached)),
    });

    const result = await resolveIndicator(IP, { enqueueLive: true, store });

    expect(store.enqueueJobs).not.toHaveBeenCalled();
    expect(result.pending).toEqual([]);
    expect(result.known.map((k) => k.source).sort()).toEqual([...ALL_SOURCES].sort());
  });
});

describe("demo and anonymous callers cannot create live jobs", () => {
  it("does not enqueue when enqueueLive is false, even with everything missing", async () => {
    const store = makeStore(); // nothing cached, nothing pending
    const demo: Viewer = { role: "demo" };

    const result = await resolveIndicator(IP, {
      enqueueLive: can(demo, "create_live_job"), // false
      store,
    });

    expect(store.enqueueJobs).not.toHaveBeenCalled();
    expect(result.pending).toEqual([]);
  });

  it("still reports pre-existing in-flight jobs to a demo caller (read-only)", async () => {
    const store = makeStore({ pendingJobSources: vi.fn(async () => ["virustotal"]) });

    const result = await resolveIndicator(IP, { enqueueLive: false, store });

    expect(store.enqueueJobs).not.toHaveBeenCalled();
    expect(result.pending).toEqual(["virustotal"]);
  });
});

describe("live enqueue for a permitted caller", () => {
  it("enqueues exactly the missing sources", async () => {
    const store = makeStore();

    const result = await resolveIndicator(IP, {
      enqueueLive: can({ role: "user" }, "create_live_job"), // true
      store,
    });

    expect(store.enqueueJobs).toHaveBeenCalledWith("IND", ALL_SOURCES);
    expect(result.pending).toEqual(ALL_SOURCES);
  });

  it("does not re-enqueue a source that already has a job", async () => {
    const store = makeStore({ pendingJobSources: vi.fn(async () => ["virustotal"]) });

    const result = await resolveIndicator(IP, { enqueueLive: true, store });

    expect(store.enqueueJobs).toHaveBeenCalledWith("IND", ["abuseipdb", "greynoise"]);
    // All three are pending afterwards: one pre-existing, two just enqueued.
    expect(result.pending.sort()).toEqual([...ALL_SOURCES].sort());
  });

  it("counts a fixture-tier hit as satisfied and skips it", async () => {
    const fixtureLookup = vi.fn(async () => [
      { source: "virustotal", status: "ok" as const, tier: "fixture" as const, verdict: null },
    ]);
    const store = makeStore({ freshEnrichments: vi.fn(async () => [cached("abuseipdb")]) });

    const result = await resolveIndicator(IP, { enqueueLive: true, store, fixtureLookup });

    expect(fixtureLookup).toHaveBeenCalledOnce();
    expect(store.enqueueJobs).toHaveBeenCalledWith("IND", ["greynoise"]);
    expect(result.known.map((k) => k.source).sort()).toEqual(["abuseipdb", "virustotal"]);
    expect(result.pending).toEqual(["greynoise"]);
  });
});
