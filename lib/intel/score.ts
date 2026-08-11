/**
 * The verdict engine — the intellectual core of the workbench. Given the set of
 * per-source `SourceVerdict`s for one indicator, it produces a single, defensible
 * verdict: a weighted-average score, the band that score falls in, the overrides
 * that beat the average, and the full contribution table so the UI can show the
 * maths. Read alongside CLAUDE.md and BUILD-PLAN §"Verdict scoring".
 *
 * The formula (BUILD-PLAN §170):
 *
 *     score = Σ (weight × confidence × assessmentValue) / Σ (weight × confidence)
 *     assessmentValue: malicious 1.0 · suspicious 0.5 · benign 0.0
 *
 * Only sources that actually reported an assessment count. A source reporting
 * `unknown` — or any non-`ok` status (`no_key`, `rate_limited`, `error`,
 * `not_found`) — is excluded from BOTH the numerator and the denominator. It is
 * never folded in as benign: absence of evidence is not evidence of benignity.
 *
 * Weight is a property of the SOURCE, not of the `SourceVerdict`, so it is
 * resolved by source id. By default that is the registry weight; tests inject a
 * `weightFor` so the arithmetic can be exercised on hand-computed fixtures
 * without coupling to the live registry's tuning.
 *
 * Degenerate inputs are a distinct state, not a band. Zero usable sources (or a
 * total weighted confidence of zero, which is the same "no evidence" condition)
 * returns `insufficient_data`. The design system renders that as structurally
 * different from `benign`, and this type keeps them structurally different too.
 */

import { sourceById } from "./registry";
import type { Assessment, SourceVerdict } from "./types";

// --- public result types ----------------------------------------------------

/** The four verdict bands, in ascending severity. Display labels live in the UI. */
export type Band = "benign" | "low" | "suspicious" | "malicious";

/** The assessments that carry scoring weight — `unknown` is excluded by construction. */
export type UsableAssessment = Exclude<Assessment, "unknown">;

/**
 * One source's line in the contribution table. `weightedConfidence` is its term
 * in the denominator and `contribution` its term in the numerator, so the table
 * reconstructs the score exactly: `Σ contribution / Σ weightedConfidence`.
 */
export interface Contribution {
  source: string;
  weight: number;
  confidence: number;
  assessment: UsableAssessment;
  assessmentValue: number;
  weightedConfidence: number;
  contribution: number;
}

/**
 * An override that beats the weighted average. Each firing rule records one,
 * with a human-readable reason, whether or not it ends up being the winning one.
 */
export interface Override {
  /** Stable rule id, e.g. "greynoise-malicious". */
  rule: string;
  /** The source id whose verdict triggered the override. */
  source: string;
  /** The band this override asserts. */
  band: Band;
  /** Why the override fired, for the analyst. */
  reason: string;
}

/** A computed verdict: a score, its band, any overrides, and the full breakdown. */
export interface ScoredVerdict {
  state: "scored";
  /** The weighted average, 0–1. */
  score: number;
  /** The band the raw `score` falls in, before overrides. */
  band: Band;
  /** The verdict band after overrides. Equal to `band` when nothing fired. */
  effectiveBand: Band;
  /** Every override that fired, most-relevant last is not implied — order is rule order. */
  overrides: Override[];
  /** Per-source breakdown of the usable sources; sums to `score`. */
  contributions: Contribution[];
}

/** Too little evidence to score. Structurally distinct from a benign verdict. */
export interface InsufficientDataVerdict {
  state: "insufficient_data";
}

export type Verdict = ScoredVerdict | InsufficientDataVerdict;

// --- constants (one place, no inline magic numbers) -------------------------

/**
 * `assessmentValue` for the scoring formula. The three usable assessments only;
 * `unknown` never reaches here because it is filtered before scoring.
 */
export const ASSESSMENT_VALUE: Record<UsableAssessment, number> = {
  malicious: 1.0,
  suspicious: 0.5,
  benign: 0.0,
};

/**
 * Band boundaries on the 0–1 score, as `>=` lower bounds. Tuned so a lone
 * full-confidence malicious source (score 1.0) reads Malicious, a lone
 * suspicious source (0.5) reads Suspicious, and a benign-dominated mix decays to
 * Low then Benign. Re-tune here, never at a call site.
 */
export const BAND_THRESHOLDS = {
  low: 0.15,
  suspicious: 0.4,
  malicious: 0.75,
} as const;

/** Ascending severity rank, used to resolve competing overrides. */
const BAND_RANK: Record<Band, number> = { benign: 0, low: 1, suspicious: 2, malicious: 3 };

// --- banding ----------------------------------------------------------------

/** The band a raw score falls in. Lower bounds are inclusive. */
export function bandFor(score: number): Band {
  if (score >= BAND_THRESHOLDS.malicious) return "malicious";
  if (score >= BAND_THRESHOLDS.suspicious) return "suspicious";
  if (score >= BAND_THRESHOLDS.low) return "low";
  return "benign";
}

// --- overrides --------------------------------------------------------------

/**
 * An override rule inspects the raw verdicts and either asserts a band or stays
 * silent. Adding one is a single entry in `OVERRIDE_RULES` — the CISA KEV and
 * abuse.ch overrides from the plan (BUILD-PLAN §177) drop in here in Phase 2
 * without restructuring: declare a `band`, and precedence is handled for you by
 * `BAND_RANK` in `resolveOverride`. Those two sources do not exist yet, so their
 * rules are intentionally absent.
 */
export type OverrideRule = (verdicts: SourceVerdict[]) => Override | null;

// GreyNoise is identified by its registry id. Kept as a literal (adapters do not
// export their id) so this rule needs no import from the source module.
const GREYNOISE = "greynoise";

/** A GreyNoise "malicious" classification is a high-signal positive; force Malicious. */
const greynoiseMalicious: OverrideRule = (verdicts) => {
  const gn = verdicts.find(
    (v) => v.source === GREYNOISE && v.status === "ok" && v.assessment === "malicious",
  );
  if (!gn) return null;
  return {
    rule: "greynoise-malicious",
    source: GREYNOISE,
    band: "malicious",
    reason:
      "GreyNoise classifies this IP as malicious — observed engaging in malicious internet-wide activity, which overrides the weighted average.",
  };
};

/**
 * A GreyNoise "benign" classification means a known benign scanner/service. It
 * pulls the verdict to Benign even when report-based sources are noisy, which is
 * the whole point of consulting GreyNoise for scanner attribution.
 */
const greynoiseBenign: OverrideRule = (verdicts) => {
  const gn = verdicts.find(
    (v) => v.source === GREYNOISE && v.status === "ok" && v.assessment === "benign",
  );
  if (!gn) return null;
  return {
    rule: "greynoise-benign",
    source: GREYNOISE,
    band: "benign",
    reason:
      "GreyNoise classifies this IP as a known benign scanner; report-based sources are treated as noise and the verdict is pulled to benign.",
  };
};

/** The registered overrides, in evaluation order. Append here to add more. */
export const OVERRIDE_RULES: OverrideRule[] = [greynoiseMalicious, greynoiseBenign];

/**
 * Resolve the winning override among those that fired: the one asserting the
 * most severe band wins (so a malicious override beats a benign one, and a future
 * KEV hit beats a GreyNoise-benign scanner call). Returns the fired overrides for
 * the record and the winner separately.
 */
function resolveOverride(verdicts: SourceVerdict[]): { fired: Override[]; winner: Override | null } {
  const fired = OVERRIDE_RULES.map((rule) => rule(verdicts)).filter(
    (o): o is Override => o !== null,
  );
  const winner = fired.reduce<Override | null>(
    (best, o) => (best === null || BAND_RANK[o.band] > BAND_RANK[best.band] ? o : best),
    null,
  );
  return { fired, winner };
}

// --- usability --------------------------------------------------------------

/** A verdict counts toward the score iff it succeeded and reported a real assessment. */
function isUsable(v: SourceVerdict): v is SourceVerdict & { assessment: UsableAssessment } {
  return v.status === "ok" && v.assessment !== "unknown";
}

// --- the engine -------------------------------------------------------------

export interface ScoreOptions {
  /**
   * Resolve a source's weight by id. Defaults to the registry weight; a source
   * with no known weight is excluded (it cannot enter a weighted average).
   */
  weightFor?: (sourceId: string) => number | undefined;
}

/**
 * Compute the verdict for one indicator from its per-source results.
 *
 * Returns `insufficient_data` when no source contributes usable evidence — zero
 * usable verdicts, or a total weighted confidence of zero (every usable source
 * had confidence 0, which is the same "no evidence" condition). Overrides apply
 * only to a computed score, so they are not consulted in that state; in practice
 * every override source is itself a usable, positive-confidence verdict.
 */
export function scoreIndicator(verdicts: SourceVerdict[], opts: ScoreOptions = {}): Verdict {
  const weightFor = opts.weightFor ?? ((id: string) => sourceById(id)?.weight);

  const contributions: Contribution[] = [];
  for (const v of verdicts) {
    if (!isUsable(v)) continue;
    const weight = weightFor(v.source);
    if (weight === undefined) continue; // unweighted source cannot enter the average

    const assessmentValue = ASSESSMENT_VALUE[v.assessment];
    const weightedConfidence = weight * v.confidence;
    contributions.push({
      source: v.source,
      weight,
      confidence: v.confidence,
      assessment: v.assessment,
      assessmentValue,
      weightedConfidence,
      contribution: weightedConfidence * assessmentValue,
    });
  }

  const denominator = contributions.reduce((sum, c) => sum + c.weightedConfidence, 0);
  if (contributions.length === 0 || denominator <= 0) {
    return { state: "insufficient_data" };
  }

  const numerator = contributions.reduce((sum, c) => sum + c.contribution, 0);
  const score = numerator / denominator;
  const band = bandFor(score);

  const { fired, winner } = resolveOverride(verdicts);
  const effectiveBand = winner ? winner.band : band;

  return { state: "scored", score, band, effectiveBand, overrides: fired, contributions };
}
