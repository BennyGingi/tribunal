/**
 * Verdict banding — the score→band boundaries, extracted into a leaf module with
 * zero dependencies (no registry, no adapters, no env, no db) so it is safe to
 * import from a client component. `score.ts` re-exports these, so the scoring
 * engine and the UI share one definition of where the band cut-points sit; there
 * is no second copy to drift.
 */

/** The four verdict bands, in ascending severity. Display labels live in the UI. */
export type Band = "benign" | "low" | "suspicious" | "malicious";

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

/** The band a raw score falls in. Lower bounds are inclusive. */
export function bandFor(score: number): Band {
  if (score >= BAND_THRESHOLDS.malicious) return "malicious";
  if (score >= BAND_THRESHOLDS.suspicious) return "suspicious";
  if (score >= BAND_THRESHOLDS.low) return "low";
  return "benign";
}
