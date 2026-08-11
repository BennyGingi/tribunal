/**
 * The enrichment worker — drains the Postgres job queue.
 *
 * Invoked by Vercel Cron (see `app/api/cron/worker/route.ts` and `vercel.json`).
 * One run claims up to `batchSize` pending jobs with a single atomic
 * `UPDATE … RETURNING` over `FOR UPDATE SKIP LOCKED` (in the store), then for
 * each: checks the per-source token bucket, calls the adapter, upserts the
 * enrichment, recomputes the aggregate verdict, and marks the job done.
 *
 * Design points:
 *  - Idempotent and concurrency-safe. The claim locks and skips rows other
 *    workers hold, so two concurrent runs never process the same job. Enrichment
 *    and verdict writes are upserts keyed by (indicator, source) / (indicator),
 *    so re-processing a job is harmless.
 *  - Our own token bucket saying "wait" is NOT a job failure: the job is
 *    rescheduled without consuming an attempt.
 *  - An upstream 429 (`rate_limited`) is a scheduled retry with backoff, not an
 *    immediate failure. Transient errors retry the same way; both give up only
 *    after `MAX_ATTEMPTS`.
 *  - All I/O is behind the injectable `WorkerStore`, `SourceRateLimiter`, and a
 *    `lookup`/`getKey` pair, so the per-job decision logic is unit-testable with
 *    no database or network. The true SKIP-LOCKED concurrency guarantee lives in
 *    the SQL and requires a real Postgres to verify (see worker.test.ts).
 */

import { createServerEnvKeyProvider } from "./keys";
import { sourceById } from "./registry";
import { getSourceRateLimiter, type SourceRateLimiter } from "./rate-limit";
import { scoreIndicator, type Band } from "./score";
import type { IndicatorType, IntelSource, KeyProvider, SourceStatus, SourceVerdict } from "./types";
import { sourceVerdictSchema } from "./types";

// --- retry policy (pure, tested) --------------------------------------------

/** Give up on a job after this many failed/rate-limited attempts. */
export const MAX_ATTEMPTS = 5;
/** First retry delay; doubles each attempt. */
export const BASE_BACKOFF_MS = 30_000;
/** Ceiling on the backoff delay. */
export const MAX_BACKOFF_MS = 60 * 60_000;

/** Statuses that are a definitive answer — store them and finish the job. */
const TERMINAL_STATUSES: ReadonlySet<SourceStatus> = new Set<SourceStatus>([
  "ok",
  "not_found",
  "no_key",
]);

/** Exponential backoff for the n-th attempt (1-based), capped. Deterministic. */
export function backoffMs(attempt: number): number {
  const exp = BASE_BACKOFF_MS * 2 ** (attempt - 1);
  return Math.min(MAX_BACKOFF_MS, exp);
}

export type Outcome =
  | { kind: "terminal" }
  | { kind: "retry"; delayMs: number }
  | { kind: "failed" };

/**
 * Decide what to do with a job given the adapter's status and the attempt count
 * (already incremented for this run). Terminal statuses finish; transient ones
 * (`rate_limited`, `error`) reschedule with backoff until `MAX_ATTEMPTS`.
 */
export function decideOutcome(status: SourceStatus, attempt: number): Outcome {
  if (TERMINAL_STATUSES.has(status)) return { kind: "terminal" };
  // rate_limited or error — transient.
  if (attempt >= MAX_ATTEMPTS) return { kind: "failed" };
  return { kind: "retry", delayMs: backoffMs(attempt) };
}

// --- store port -------------------------------------------------------------

export interface ClaimedJob {
  id: string;
  indicatorId: string;
  source: string;
  attempts: number;
}

export interface EnrichmentUpsert {
  indicatorId: string;
  source: string;
  status: SourceStatus;
  normalized: SourceVerdict;
  raw: unknown;
  fetchedAt: Date;
  expiresAt: Date | null;
}

export interface VerdictUpsert {
  indicatorId: string;
  score: number;
  band: Band;
  contributions: unknown;
  overrides: unknown;
}

/** Everything the worker touches in the database. Injectable for tests. */
export interface WorkerStore {
  /** Atomically claim up to `limit` due pending jobs (FOR UPDATE SKIP LOCKED). */
  claim(limit: number, workerId: string, now: Date): Promise<ClaimedJob[]>;
  /** The indicator identity needed to reconstruct the adapter input. */
  indicator(
    indicatorId: string,
  ): Promise<{ type: IndicatorType; value: string; canonicalValue: string } | null>;
  upsertEnrichment(e: EnrichmentUpsert): Promise<void>;
  /** state → done. */
  finishJob(jobId: string): Promise<void>;
  /** state → pending, scheduled in the future. `attempts` may be unchanged (throttle) or incremented. */
  retryJob(
    jobId: string,
    scheduledAt: Date,
    attempts: number,
    lastError: string | null,
  ): Promise<void>;
  /** state → failed. */
  failJob(jobId: string, attempts: number, lastError: string): Promise<void>;
  /** Every stored normalized SourceVerdict for the indicator, for rescoring. */
  enrichmentVerdicts(indicatorId: string): Promise<SourceVerdict[]>;
  upsertVerdict(v: VerdictUpsert): Promise<void>;
}

// --- dependencies -----------------------------------------------------------

export interface WorkerDeps {
  store: WorkerStore;
  limiter: SourceRateLimiter;
  getKey: KeyProvider;
  /** Resolve an adapter by source id. Defaults to the registry. */
  lookupSource?: (sourceId: string) => IntelSource | undefined;
  now?: () => number;
  workerId?: string;
  batchSize?: number;
}

export interface RunSummary {
  claimed: number;
  terminal: number;
  retried: number;
  failed: number;
  throttled: number;
}

const DEFAULT_BATCH = 10;

/** Process one claimed job. Returns which bucket it fell into, for the summary. */
export async function processJob(
  job: ClaimedJob,
  deps: WorkerDeps,
): Promise<keyof Omit<RunSummary, "claimed">> {
  const now = deps.now ?? Date.now;
  const lookupSource = deps.lookupSource ?? sourceById;

  const source = lookupSource(job.source);
  if (!source) {
    await deps.store.failJob(job.id, job.attempts, `unknown source: ${job.source}`);
    return "failed";
  }

  // Our own quota gate. Not the job's fault — reschedule without an attempt.
  const bucket = await deps.limiter.take(job.source);
  if (!bucket.ok) {
    await deps.store.retryJob(job.id, new Date(bucket.resetAt), job.attempts, null);
    return "throttled";
  }

  const indicator = await deps.store.indicator(job.indicatorId);
  if (!indicator) {
    await deps.store.failJob(job.id, job.attempts, "indicator missing");
    return "failed";
  }

  // The adapters key on type + canonical value; hashKind is not needed for routing.
  const parsed = {
    type: indicator.type,
    value: indicator.canonicalValue,
    original: indicator.value,
  };

  let verdict: SourceVerdict;
  try {
    verdict = await source.lookup({ indicator: parsed, getKey: deps.getKey });
  } catch {
    // Adapters must not throw for expected conditions; guard anyway. Synthesize
    // an error verdict so the job takes the transient-retry path.
    verdict = {
      source: job.source,
      status: "error",
      assessment: "unknown",
      confidence: 0,
      signals: [],
      links: [],
      raw: null,
      fetchedAt: new Date(now()).toISOString(),
    };
  }

  const attempt = job.attempts + 1;
  const outcome = decideOutcome(verdict.status, attempt);

  if (outcome.kind === "retry") {
    await deps.store.retryJob(job.id, new Date(now() + outcome.delayMs), attempt, verdict.status);
    return "retried";
  }
  if (outcome.kind === "failed") {
    await deps.store.failJob(job.id, attempt, verdict.status);
    return "failed";
  }

  // Terminal: persist the result, finish the job, and recompute the verdict.
  const ttl = source.ttlSeconds(indicator.type);
  const fetchedAt = new Date(verdict.fetchedAt);
  await deps.store.upsertEnrichment({
    indicatorId: job.indicatorId,
    source: job.source,
    status: verdict.status,
    normalized: verdict,
    raw: verdict.raw,
    fetchedAt,
    expiresAt: ttl > 0 ? new Date(fetchedAt.getTime() + ttl * 1000) : null,
  });
  await deps.store.finishJob(job.id);
  await recomputeVerdict(job.indicatorId, deps);
  return "terminal";
}

/** Rescore the indicator from all its stored enrichments and upsert the verdict. */
export async function recomputeVerdict(indicatorId: string, deps: WorkerDeps): Promise<void> {
  const verdicts = await deps.store.enrichmentVerdicts(indicatorId);
  const result = scoreIndicator(verdicts);
  if (result.state !== "scored") return; // insufficient data → no verdict row
  await deps.store.upsertVerdict({
    indicatorId,
    score: result.score,
    band: result.effectiveBand,
    contributions: result.contributions,
    overrides: result.overrides,
  });
}

/** Claim and process one batch. Safe to run concurrently with other instances. */
export async function processJobs(deps: WorkerDeps): Promise<RunSummary> {
  const now = deps.now ?? Date.now;
  const workerId = deps.workerId ?? `worker-${Math.random().toString(36).slice(2, 10)}`;
  const batchSize = deps.batchSize ?? DEFAULT_BATCH;

  const jobs = await deps.store.claim(batchSize, workerId, new Date(now()));
  const summary: RunSummary = { claimed: jobs.length, terminal: 0, retried: 0, failed: 0, throttled: 0 };

  for (const job of jobs) {
    const bucket = await processJob(job, deps);
    summary[bucket] += 1;
  }
  return summary;
}

// --- default dependencies ---------------------------------------------------

/** Parse a stored `normalized` blob back into a SourceVerdict, or null. */
export function toStoredVerdict(normalized: unknown): SourceVerdict | null {
  const parsed = sourceVerdictSchema.safeParse(normalized);
  return parsed.success ? parsed.data : null;
}

/** Build the worker dependencies used by the cron route. */
export function defaultWorkerDeps(store: WorkerStore): WorkerDeps {
  return {
    store,
    limiter: getSourceRateLimiter(),
    // Server-env keys only; the worker has no user session for BYOK.
    getKey: createServerEnvKeyProvider(),
  };
}
