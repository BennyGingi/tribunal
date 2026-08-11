/**
 * Indicator resolution — the front of the enrichment pipeline.
 *
 * Given a parsed indicator, `resolveIndicator` returns immediately with whatever
 * is already known and enqueues one job per still-missing source for the worker
 * to drain. It consults three tiers in order:
 *
 *   1. Fixture tier — seeded demo data (Task 1.8). It does not exist yet, so the
 *      seam is an injectable `fixtureLookup` that resolves nothing by default.
 *      There is deliberately NO fake fixture data here; when the tier lands it
 *      supplies the real hook.
 *   2. Cache tier — non-expired rows in `enrichments` (a shared, cross-user
 *      cache keyed by indicator; see schema.ts).
 *   3. Live tier — for sources neither the fixture nor the cache satisfied, one
 *      `enrichment_jobs` row each, drained by the cron worker.
 *
 * Live enqueue is gated by the caller: anonymous and demo callers pass
 * `enqueueLive: false` (they still read the fixture and cache tiers) so they can
 * never create live jobs. The authorization decision is made in the route via
 * `lib/auth` — this module only honours the flag it is given.
 *
 * All database access is behind the injectable `ResolveStore` port. The default
 * port (`createResolveStore`, in `resolve-store.ts`) is loaded lazily so that
 * importing this module pulls in no database/`env` code — the resolution logic
 * stays unit-testable with an injected fake and no live Postgres.
 */

import type { ParsedIndicator } from "./parse";
import { sourcesSupporting } from "./registry";
import type { IndicatorType, SourceStatus, SourceVerdict } from "./types";

/** A result the fixture or cache tier already holds for one source. */
export interface KnownEnrichment {
  source: string;
  status: SourceStatus;
  tier: "fixture" | "cache" | "live";
  /** The normalized SourceVerdict, or null if the stored row failed validation. */
  verdict: SourceVerdict | null;
}

/** The current stored aggregate verdict, as persisted (not recomputed here). */
export interface StoredVerdict {
  score: string;
  band: string;
  contributions: unknown;
  overrides: unknown;
}

export interface ResolveResult {
  indicatorId: string;
  type: IndicatorType;
  canonicalValue: string;
  /** Sources already answered by the fixture or cache tier. */
  known: KnownEnrichment[];
  /** Sources with a job in flight (pre-existing, plus any this call enqueued). */
  pending: string[];
  /** The current aggregate verdict, if one has been computed. */
  verdict: StoredVerdict | null;
}

/**
 * SEAM (Task 1.8): resolve fixture-tier hits for an indicator. The default
 * resolves nothing — the fixture tier does not exist yet, and this module must
 * not invent data. Task 1.8 replaces the default with the real lookup.
 */
export type FixtureLookup = (indicator: ParsedIndicator) => Promise<KnownEnrichment[]>;
const NO_FIXTURES: FixtureLookup = () => Promise.resolve([]);

/** The database operations resolution needs. Injectable for tests. */
export interface ResolveStore {
  /** Insert-or-touch the indicator, returning its stable id. */
  upsertIndicator(indicator: ParsedIndicator): Promise<{ id: string }>;
  /** Non-expired cache rows for the indicator. */
  freshEnrichments(indicatorId: string, now: Date): Promise<KnownEnrichment[]>;
  /** Sources with a pending or running job for the indicator. */
  pendingJobSources(indicatorId: string): Promise<string[]>;
  /** Enqueue one job per source. No-op on an empty list. */
  enqueueJobs(indicatorId: string, sources: string[]): Promise<void>;
  /** The current aggregate verdict, or null. */
  currentVerdict(indicatorId: string): Promise<StoredVerdict | null>;
}

export interface ResolveOptions {
  /** Create live jobs for missing sources. False for anonymous/demo callers. */
  enqueueLive: boolean;
  /** Injectable clock. */
  now?: () => Date;
  /** Fixture-tier hook (Task 1.8 seam). Defaults to none. */
  fixtureLookup?: FixtureLookup;
  /** Database port. Defaults to the shared-cache-backed implementation. */
  store?: ResolveStore;
}

/**
 * Resolve an indicator: report what is known, enqueue what is missing (when
 * permitted), and return without waiting on any upstream.
 */
export async function resolveIndicator(
  indicator: ParsedIndicator,
  options: ResolveOptions,
): Promise<ResolveResult> {
  const now = options.now ?? (() => new Date());
  const fixtureLookup = options.fixtureLookup ?? NO_FIXTURES;
  // Load the DB-backed store lazily so tests importing this module do not pull in
  // `env`/`db` when they inject their own store.
  const store = options.store ?? (await import("./resolve-store")).createResolveStore();

  const { id } = await store.upsertIndicator(indicator);

  const supported = sourcesSupporting(indicator.type).map((s) => s.id);

  const fixtureHits = await fixtureLookup(indicator);
  const cacheHits = await store.freshEnrichments(id, now());
  const known = [...fixtureHits, ...cacheHits];

  const satisfied = new Set(known.map((k) => k.source));
  const missing = supported.filter((s) => !satisfied.has(s));

  // Existing in-flight jobs are visible to every caller (the cache is shared);
  // only a permitted caller may enqueue the remaining missing sources.
  const existingPending = (await store.pendingJobSources(id)).filter((s) => missing.includes(s));
  let pending = existingPending;
  if (options.enqueueLive && missing.length > 0) {
    const toEnqueue = missing.filter((s) => !existingPending.includes(s));
    await store.enqueueJobs(id, toEnqueue);
    pending = missing;
  }

  const verdict = await store.currentVerdict(id);

  return {
    indicatorId: id,
    type: indicator.type,
    canonicalValue: indicator.value,
    known,
    pending,
    verdict,
  };
}
