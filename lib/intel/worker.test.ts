import { describe, expect, it, vi } from "vitest";
import {
  BASE_BACKOFF_MS,
  MAX_ATTEMPTS,
  MAX_BACKOFF_MS,
  backoffMs,
  decideOutcome,
  processJob,
  processJobs,
  recomputeVerdict,
  type ClaimedJob,
  type WorkerDeps,
  type WorkerStore,
} from "./worker";
import type { IntelSource, SourceStatus, SourceVerdict } from "./types";

/**
 * Unit spec for the worker's per-job decision logic. All I/O is faked, so these
 * exercise the retry policy, the 429-as-scheduled-retry path, the throttle path,
 * and verdict recomputation without a database or network.
 *
 * NOT covered here (documented, not asserted): the atomic claim's SKIP LOCKED
 * concurrency guarantee. That lives in the SQL in `worker-store.ts` and can only
 * be verified against a real Postgres, which is unavailable in this test
 * environment (the app uses Neon over HTTP; there is no local server to open two
 * competing transactions against). The claim is written to the standard
 * queue-claim pattern; its correctness under contention is unverified here.
 */

const NOW = 1_700_000_000_000;

function verdict(source: string, status: SourceStatus, extra?: Partial<SourceVerdict>): SourceVerdict {
  return {
    source,
    status,
    assessment: "unknown",
    confidence: 0,
    signals: [],
    links: [],
    raw: null,
    fetchedAt: new Date(NOW).toISOString(),
    ...extra,
  };
}

function fakeSource(id: string, lookup: IntelSource["lookup"], ttl = 3600): IntelSource {
  return { id, label: id, supports: ["ip"], needsKey: false, weight: 0.5, ttlSeconds: () => ttl, lookup };
}

function makeStore(overrides: Partial<WorkerStore> = {}): WorkerStore {
  return {
    claim: vi.fn(async () => []),
    indicator: vi.fn(async () => ({ type: "ip" as const, value: "1.2.3.4", canonicalValue: "1.2.3.4" })),
    upsertEnrichment: vi.fn(async () => {}),
    finishJob: vi.fn(async () => {}),
    retryJob: vi.fn(async () => {}),
    failJob: vi.fn(async () => {}),
    enrichmentVerdicts: vi.fn(async () => []),
    upsertVerdict: vi.fn(async () => {}),
    ...overrides,
  };
}

function makeDeps(
  store: WorkerStore,
  sources: Record<string, IntelSource>,
  limiterOk = true,
  resetAt = NOW + 5000,
): WorkerDeps {
  return {
    store,
    limiter: { take: vi.fn(async () => ({ ok: limiterOk, remaining: 0, resetAt })) },
    getKey: async () => undefined,
    lookupSource: (id) => sources[id],
    now: () => NOW,
  };
}

const job = (over: Partial<ClaimedJob> = {}): ClaimedJob => ({
  id: "job-1",
  indicatorId: "ind-1",
  source: "virustotal",
  attempts: 0,
  ...over,
});

// ---------------------------------------------------------------------------

describe("backoffMs", () => {
  it("doubles from the base and caps", () => {
    expect(backoffMs(1)).toBe(BASE_BACKOFF_MS); // 30s
    expect(backoffMs(2)).toBe(BASE_BACKOFF_MS * 2); // 60s
    expect(backoffMs(3)).toBe(BASE_BACKOFF_MS * 4); // 120s
    expect(backoffMs(4)).toBe(BASE_BACKOFF_MS * 8); // 240s
    expect(backoffMs(20)).toBe(MAX_BACKOFF_MS); // capped
  });
});

describe("decideOutcome", () => {
  it("finishes terminal statuses", () => {
    for (const s of ["ok", "not_found", "no_key"] as SourceStatus[]) {
      expect(decideOutcome(s, 1)).toEqual({ kind: "terminal" });
    }
  });

  it("retries transient statuses with backoff below the attempt cap", () => {
    expect(decideOutcome("rate_limited", 1)).toEqual({ kind: "retry", delayMs: backoffMs(1) });
    expect(decideOutcome("error", 2)).toEqual({ kind: "retry", delayMs: backoffMs(2) });
  });

  it("fails once attempts reach the cap", () => {
    expect(decideOutcome("rate_limited", MAX_ATTEMPTS)).toEqual({ kind: "failed" });
    expect(decideOutcome("error", MAX_ATTEMPTS + 1)).toEqual({ kind: "failed" });
  });
});

describe("processJob", () => {
  it("throttles (reschedules, no attempt spent, no lookup) when our token bucket is empty", async () => {
    const lookup = vi.fn();
    const store = makeStore();
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) }, false, NOW + 8000);

    const result = await processJob(job({ attempts: 2 }), deps);

    expect(result).toBe("throttled");
    expect(lookup).not.toHaveBeenCalled();
    expect(store.retryJob).toHaveBeenCalledWith("job-1", new Date(NOW + 8000), 2, null);
    expect(store.failJob).not.toHaveBeenCalled();
  });

  it("treats an upstream 429 as a scheduled retry, not a failure", async () => {
    const lookup = vi.fn(async () => verdict("virustotal", "rate_limited"));
    const store = makeStore();
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) });

    const result = await processJob(job({ attempts: 0 }), deps);

    expect(result).toBe("retried");
    expect(store.retryJob).toHaveBeenCalledWith(
      "job-1",
      new Date(NOW + backoffMs(1)),
      1,
      "rate_limited",
    );
    expect(store.failJob).not.toHaveBeenCalled();
    expect(store.upsertEnrichment).not.toHaveBeenCalled();
  });

  it("fails a 429 only after the attempt cap is reached", async () => {
    const lookup = vi.fn(async () => verdict("virustotal", "rate_limited"));
    const store = makeStore();
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) });

    const result = await processJob(job({ attempts: MAX_ATTEMPTS - 1 }), deps);

    expect(result).toBe("failed");
    expect(store.failJob).toHaveBeenCalledWith("job-1", MAX_ATTEMPTS, "rate_limited");
    expect(store.retryJob).not.toHaveBeenCalled();
  });

  it("persists a terminal result, finishes the job, and recomputes the verdict", async () => {
    const ok = verdict("virustotal", "ok", { assessment: "malicious", confidence: 1, raw: { hit: true } });
    const lookup = vi.fn(async () => ok);
    const store = makeStore({ enrichmentVerdicts: vi.fn(async () => [ok]) });
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup, 3600) });

    const result = await processJob(job(), deps);

    expect(result).toBe("terminal");
    expect(store.upsertEnrichment).toHaveBeenCalledWith(
      expect.objectContaining({
        indicatorId: "ind-1",
        source: "virustotal",
        status: "ok",
        normalized: ok,
        raw: { hit: true },
        expiresAt: new Date(NOW + 3600 * 1000),
      }),
    );
    expect(store.finishJob).toHaveBeenCalledWith("job-1");
    // Recompute: a lone full-confidence malicious VirusTotal result → Malicious.
    expect(store.upsertVerdict).toHaveBeenCalledWith(
      expect.objectContaining({ indicatorId: "ind-1", score: 1, band: "malicious" }),
    );
  });

  it("retries when the adapter throws (guarded as a transient error)", async () => {
    const lookup = vi.fn(async () => {
      throw new Error("boom");
    });
    const store = makeStore();
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) });

    const result = await processJob(job({ attempts: 0 }), deps);

    expect(result).toBe("retried");
    expect(store.retryJob).toHaveBeenCalledWith("job-1", new Date(NOW + backoffMs(1)), 1, "error");
  });

  it("fails a job whose source is not registered", async () => {
    const store = makeStore();
    const deps = makeDeps(store, {}); // no source for "virustotal"

    const result = await processJob(job(), deps);

    expect(result).toBe("failed");
    expect(store.failJob).toHaveBeenCalledWith("job-1", 0, "unknown source: virustotal");
  });

  it("fails a job whose indicator has vanished", async () => {
    const lookup = vi.fn(async () => verdict("virustotal", "ok"));
    const store = makeStore({ indicator: vi.fn(async () => null) });
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) });

    const result = await processJob(job(), deps);

    expect(result).toBe("failed");
    expect(store.failJob).toHaveBeenCalledWith("job-1", 0, "indicator missing");
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("recomputeVerdict", () => {
  it("upserts a scored verdict from stored enrichments", async () => {
    const store = makeStore({
      enrichmentVerdicts: vi.fn(async () => [
        verdict("virustotal", "ok", { assessment: "malicious", confidence: 1 }),
      ]),
    });
    const deps = makeDeps(store, {});

    await recomputeVerdict("ind-1", deps);

    expect(store.upsertVerdict).toHaveBeenCalledWith(
      expect.objectContaining({ indicatorId: "ind-1", score: 1, band: "malicious" }),
    );
  });

  it("writes no verdict when there is insufficient data", async () => {
    const store = makeStore({ enrichmentVerdicts: vi.fn(async () => []) });
    const deps = makeDeps(store, {});

    await recomputeVerdict("ind-1", deps);

    expect(store.upsertVerdict).not.toHaveBeenCalled();
  });
});

describe("processJobs", () => {
  it("claims a batch and tallies each job's outcome", async () => {
    const claimed: ClaimedJob[] = [
      job({ id: "a", source: "virustotal" }),
      job({ id: "b", source: "virustotal" }),
    ];
    const store = makeStore({ claim: vi.fn(async () => claimed) });
    const lookup = vi.fn(async () => verdict("virustotal", "not_found"));
    const deps = makeDeps(store, { virustotal: fakeSource("virustotal", lookup) });

    const summary = await processJobs(deps);

    expect(summary).toEqual({ claimed: 2, terminal: 2, retried: 0, failed: 0, throttled: 0 });
    expect(store.claim).toHaveBeenCalledTimes(1);
  });
});
