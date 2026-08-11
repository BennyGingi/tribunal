/**
 * Pure view logic for the indicator detail page.
 *
 * Everything here is framework- and IO-free: the SSE payload schemas the client
 * validates events against, the reducer that folds a `source` event into the row
 * list, and the derivation of the verdict header's three states. Kept out of the
 * React components so the maths the analyst relies on is unit-tested in isolation
 * (detail-view.test.ts), not asserted through the DOM.
 *
 * The stream (app/api/enrich/stream) is our own endpoint, but its frames still
 * cross a network boundary, so they are parsed with Zod exactly like an upstream
 * body would be — a malformed frame is dropped, never trusted.
 */

import { z } from "zod";
import { bandFor, type Band } from "./bands";
import type { IndicatorType, SourceStatus, SourceVerdict } from "./types";
import { SOURCE_STATUSES, sourceVerdictSchema } from "./types";

// --- SSE payload schemas -----------------------------------------------------

const TIERS = ["fixture", "cache", "live"] as const;
export type Tier = (typeof TIERS)[number];

/** One `source` event: an enrichment that has landed for this indicator. */
export const sourceEventSchema = z.object({
  source: z.string().min(1),
  status: z.enum(SOURCE_STATUSES),
  tier: z.enum(TIERS),
  /** The normalized verdict, or null when the stored row failed validation. */
  verdict: sourceVerdictSchema.nullable(),
});
export type SourceEvent = z.infer<typeof sourceEventSchema>;

/** One line of the contribution table (mirrors score.ts `Contribution`). */
export const contributionSchema = z.object({
  source: z.string(),
  weight: z.number(),
  confidence: z.number(),
  assessment: z.enum(["malicious", "suspicious", "benign"]),
  assessmentValue: z.number(),
  weightedConfidence: z.number(),
  contribution: z.number(),
});
export type ContributionRow = z.infer<typeof contributionSchema>;

/** A fired override (mirrors score.ts `Override`). */
export const overrideSchema = z.object({
  rule: z.string(),
  source: z.string(),
  band: z.enum(["benign", "low", "suspicious", "malicious"]),
  reason: z.string(),
});
export type OverrideRow = z.infer<typeof overrideSchema>;

/**
 * The stored verdict as the stream sends it. `score` arrives as a Postgres
 * numeric string; `band` is the EFFECTIVE band (the worker persists only that),
 * so the arithmetic band is recomputed from `score` for the "show the maths"
 * override display.
 */
export const storedVerdictSchema = z.object({
  score: z.union([z.string(), z.number()]),
  band: z.enum(["benign", "low", "suspicious", "malicious"]),
  contributions: z.array(contributionSchema).default([]),
  overrides: z.array(overrideSchema).default([]),
});
export type StoredVerdict = z.infer<typeof storedVerdictSchema>;

/** The `verdict` event is the stored verdict or `null` (nothing scored yet). */
export const verdictEventSchema = storedVerdictSchema.nullable();

/** The `done` event: the stream has drained (or hit its per-connection cap). */
export const doneEventSchema = z.object({ timedOut: z.boolean() });

// --- verdict header state ----------------------------------------------------

/**
 * The header is one of three structurally distinct states:
 *  - `scored`      — a verdict exists; show band, score, and the contribution table.
 *  - `insufficient`— the stream finished with no verdict row: not enough usable
 *                    evidence to score. Rendered hatched, never as a benign score.
 *  - `pending`     — still streaming; nothing scored yet.
 */
export type VerdictView =
  | {
      state: "scored";
      score: number;
      /** The band the raw score falls in, before overrides. */
      arithmeticBand: Band;
      /** The band after overrides — what the verdict actually is. */
      effectiveBand: Band;
      /** True when an override moved the band off the arithmetic result. */
      overridden: boolean;
      overrides: OverrideRow[];
      contributions: ContributionRow[];
    }
  | { state: "insufficient" }
  | { state: "pending" };

/** Parse a numeric that may arrive as a Postgres string. */
function toScore(score: string | number): number {
  return typeof score === "string" ? Number(score) : score;
}

/**
 * Derive the header state from the current verdict and whether the stream is
 * still open. A present verdict is always `scored`; its absence means `pending`
 * while streaming and `insufficient` once the stream has closed with nothing to
 * show. Insufficient data is a state of its own here, never a benign verdict.
 */
export function deriveVerdictView(verdict: StoredVerdict | null, streaming: boolean): VerdictView {
  if (verdict) {
    const score = toScore(verdict.score);
    const arithmeticBand = bandFor(score);
    return {
      state: "scored",
      score,
      arithmeticBand,
      effectiveBand: verdict.band,
      overridden: verdict.overrides.length > 0,
      overrides: verdict.overrides,
      contributions: verdict.contributions,
    };
  }
  return streaming ? { state: "pending" } : { state: "insufficient" };
}

// --- per-source rows ---------------------------------------------------------

/** A source known at server-render time (from the fresh-enrichments cache read). */
export interface KnownSource {
  source: string;
  status: SourceStatus;
  tier: Tier;
  verdict: SourceVerdict | null;
}

/** The display state of one source row. */
export type SourceRow =
  | { id: string; label: string; state: "pending" }
  | { id: string; label: string; state: "idle" }
  | {
      id: string;
      label: string;
      state: "done";
      status: SourceStatus;
      tier: Tier;
      verdict: SourceVerdict | null;
    };

/** A registered source's identity, passed from the server (never the adapter). */
export interface SourceIdentity {
  id: string;
  label: string;
}

/**
 * Build the initial row list: every source this indicator type supports, in
 * registry order, seeded from what the server already knows. A source with a
 * cached result is `done`; one with a job in flight is `pending`; one that is
 * neither (e.g. an anonymous caller never enqueued it) is `idle` — which must
 * read as "not queried", never as a clean result.
 */
export function initialRows(
  sources: SourceIdentity[],
  known: KnownSource[],
  pending: string[],
): SourceRow[] {
  const knownBySource = new Map(known.map((k) => [k.source, k]));
  const pendingSet = new Set(pending);
  return sources.map(({ id, label }) => {
    const hit = knownBySource.get(id);
    if (hit) {
      return { id, label, state: "done", status: hit.status, tier: hit.tier, verdict: hit.verdict };
    }
    if (pendingSet.has(id)) return { id, label, state: "pending" };
    return { id, label, state: "idle" };
  });
}

/**
 * Fold a `source` event into the rows: the matching row resolves to `done`. An
 * event for a source not in the list is ignored (the supported set is fixed by
 * indicator type). Returns the same array reference when nothing changed so the
 * caller can skip a re-render.
 */
export function applySourceEvent(rows: SourceRow[], event: SourceEvent): SourceRow[] {
  let changed = false;
  const next = rows.map((row) => {
    if (row.id !== event.source) return row;
    changed = true;
    return {
      id: row.id,
      label: row.label,
      state: "done" as const,
      status: event.status,
      tier: event.tier,
      verdict: event.verdict,
    };
  });
  return changed ? next : rows;
}

/** Whether any source still has work outstanding (drives the "keep streaming" flag). */
export function hasPending(rows: SourceRow[]): boolean {
  return rows.some((r) => r.state === "pending");
}

// --- shared display metadata -------------------------------------------------

/** How each non-scoring source outcome is described. Excluded ≠ benign. */
export const STATUS_COPY: Record<
  Exclude<SourceStatus, "ok">,
  { label: string; detail: string }
> = {
  not_found: {
    label: "Not found",
    detail: "This source has no record of the indicator. Absence is not a clean bill of health.",
  },
  no_key: {
    label: "No key configured",
    detail: "Add an API key for this source under Settings → Keys to enable live lookups.",
  },
  rate_limited: {
    label: "Rate limited",
    detail: "The source's quota is exhausted right now. It will be retried automatically.",
  },
  error: {
    label: "Lookup failed",
    detail: "The source returned an error. It will be retried; try again shortly.",
  },
};

/** Indicator types whose canonical value is defangable (for the copy control). */
export const DEFANGABLE: ReadonlySet<IndicatorType> = new Set<IndicatorType>([
  "ip",
  "domain",
  "url",
  "email",
]);
