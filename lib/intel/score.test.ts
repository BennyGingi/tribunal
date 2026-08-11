import { describe, expect, it } from "vitest";
import {
  ASSESSMENT_VALUE,
  BAND_THRESHOLDS,
  bandFor,
  scoreIndicator,
  type Contribution,
  type ScoreOptions,
  type ScoredVerdict,
} from "./score";
import type { Assessment, SourceStatus, SourceVerdict } from "./types";

/**
 * These tests are the specification for the verdict engine. Fixtures are
 * hand-computed and spelled out in each case so the arithmetic is auditable.
 */

/** Build a `SourceVerdict` with only the fields the scorer reads. */
function verdict(
  source: string,
  assessment: Assessment,
  confidence: number,
  status: SourceStatus = "ok",
): SourceVerdict {
  return {
    source,
    status,
    assessment,
    confidence,
    signals: [],
    links: [],
    raw: null,
    fetchedAt: "2026-08-11T00:00:00.000Z",
  };
}

/** Inject fixed weights so arithmetic tests don't depend on registry tuning. */
function weights(map: Record<string, number>): ScoreOptions {
  return { weightFor: (id) => map[id] };
}

/** Re-derive the score from a contribution table, to prove it reconstructs. */
function reconstruct(contributions: Contribution[]): number {
  const num = contributions.reduce((s, c) => s + c.contribution, 0);
  const den = contributions.reduce((s, c) => s + c.weightedConfidence, 0);
  return num / den;
}

/** Narrow to the scored state or fail loudly. */
function scored(v: ReturnType<typeof scoreIndicator>): ScoredVerdict {
  if (v.state !== "scored") throw new Error(`expected scored, got ${v.state}`);
  return v;
}

// ---------------------------------------------------------------------------

describe("assessmentValue mapping (BUILD-PLAN §170)", () => {
  it("is malicious 1.0, suspicious 0.5, benign 0.0", () => {
    expect(ASSESSMENT_VALUE).toEqual({ malicious: 1.0, suspicious: 0.5, benign: 0.0 });
  });
});

describe("weighted-average arithmetic", () => {
  it("a lone full-confidence malicious source scores 1.0 (Malicious)", () => {
    // num = 0.9·1·1 = 0.9 ; den = 0.9·1 = 0.9 ; score = 1.0
    const v = scored(scoreIndicator([verdict("vt", "malicious", 1)], weights({ vt: 0.9 })));
    expect(v.score).toBe(1);
    expect(v.band).toBe("malicious");
  });

  it("a lone full-confidence suspicious source scores 0.5 (Suspicious)", () => {
    // num = 0.5·1·0.5 = 0.25 ; den = 0.5 ; score = 0.5
    const v = scored(scoreIndicator([verdict("s", "suspicious", 1)], weights({ s: 0.5 })));
    expect(v.score).toBe(0.5);
    expect(v.band).toBe("suspicious");
  });

  it("a lone benign source scores 0.0 (Benign), regardless of its weight/confidence", () => {
    // num = 0.6·0.4·0 = 0 ; den = 0.24 ; score = 0
    const v = scored(scoreIndicator([verdict("a", "benign", 0.4)], weights({ a: 0.6 })));
    expect(v.score).toBe(0);
    expect(v.band).toBe("benign");
  });

  it("blends sources by weight × confidence", () => {
    // malicious(0.9·1) contributes 0.9 ; benign(0.6·0.4) contributes 0
    // num = 0.9 ; den = 0.9 + 0.24 = 1.14 ; score = 0.7894… → Malicious
    const v = scored(
      scoreIndicator(
        [verdict("vt", "malicious", 1), verdict("a", "benign", 0.4)],
        weights({ vt: 0.9, a: 0.6 }),
      ),
    );
    expect(v.score).toBeCloseTo(0.9 / 1.14, 10);
    expect(v.band).toBe("malicious");
  });

  it("folds a suspicious source in at half value", () => {
    // num = 1 + 0.5 + 0 = 1.5 ; den = 3 ; score = 0.5
    const v = scored(
      scoreIndicator(
        [
          verdict("m", "malicious", 1),
          verdict("s", "suspicious", 1),
          verdict("b", "benign", 1),
        ],
        weights({ m: 1, s: 1, b: 1 }),
      ),
    );
    expect(v.score).toBe(0.5);
    expect(v.band).toBe("suspicious");
  });
});

describe("contribution breakdown", () => {
  it("returns one row per usable source with the exact terms", () => {
    const v = scored(
      scoreIndicator(
        [verdict("vt", "malicious", 1), verdict("a", "benign", 0.4)],
        weights({ vt: 0.9, a: 0.6 }),
      ),
    );
    expect(v.contributions).toEqual([
      {
        source: "vt",
        weight: 0.9,
        confidence: 1,
        assessment: "malicious",
        assessmentValue: 1,
        weightedConfidence: 0.9,
        contribution: 0.9,
      },
      {
        source: "a",
        weight: 0.6,
        confidence: 0.4,
        assessment: "benign",
        assessmentValue: 0,
        weightedConfidence: 0.6 * 0.4,
        contribution: 0,
      },
    ]);
  });

  it("reconstructs the reported score from the breakdown", () => {
    const v = scored(
      scoreIndicator(
        [
          verdict("m", "malicious", 0.8),
          verdict("s", "suspicious", 0.5),
          verdict("b", "benign", 1),
        ],
        weights({ m: 0.9, s: 0.6, b: 0.7 }),
      ),
    );
    expect(reconstruct(v.contributions)).toBeCloseTo(v.score, 12);
  });
});

describe("exclusion of non-contributing sources", () => {
  const excludedStatuses: SourceStatus[] = ["no_key", "rate_limited", "error", "not_found"];

  it("excludes unknown and every non-ok status from both numerator and denominator", () => {
    const verdicts: SourceVerdict[] = [
      verdict("vt", "malicious", 1), // the only usable source
      verdict("u", "unknown", 1), // ok but unknown → excluded
      ...excludedStatuses.map((st, i) => verdict(`x${i}`, "unknown", 1, st)),
    ];
    const w: Record<string, number> = { vt: 0.9, u: 0.9 };
    excludedStatuses.forEach((_, i) => (w[`x${i}`] = 0.9));

    const v = scored(scoreIndicator(verdicts, weights(w)));
    expect(v.contributions.map((c) => c.source)).toEqual(["vt"]);
    expect(v.score).toBe(1); // exactly as if only vt were present
  });

  it("never counts an excluded source as benign", () => {
    // A lone malicious source among errors must not be diluted toward benign.
    const v = scored(
      scoreIndicator(
        [verdict("vt", "malicious", 1), verdict("a", "unknown", 1, "error")],
        weights({ vt: 0.9, a: 0.9 }),
      ),
    );
    expect(v.score).toBe(1);
    expect(v.band).toBe("malicious");
  });

  it("excludes a source with no known weight", () => {
    // weightFor returns undefined for "ghost"; only vt contributes.
    const v = scored(
      scoreIndicator(
        [verdict("vt", "malicious", 1), verdict("ghost", "malicious", 1)],
        weights({ vt: 0.9 }),
      ),
    );
    expect(v.contributions.map((c) => c.source)).toEqual(["vt"]);
  });
});

describe("insufficient data (a distinct state, not a band)", () => {
  it("returns insufficient_data for no sources at all", () => {
    expect(scoreIndicator([]).state).toBe("insufficient_data");
  });

  it("returns insufficient_data when every source is excluded", () => {
    const v = scoreIndicator(
      [
        verdict("a", "unknown", 1),
        verdict("b", "unknown", 1, "no_key"),
        verdict("c", "unknown", 1, "error"),
      ],
      weights({ a: 0.9, b: 0.9, c: 0.9 }),
    );
    expect(v.state).toBe("insufficient_data");
  });

  it("returns insufficient_data when total weighted confidence is zero", () => {
    // Usable assessments, but zero confidence everywhere → no evidence weight.
    const v = scoreIndicator(
      [verdict("a", "malicious", 0), verdict("b", "benign", 0)],
      weights({ a: 0.9, b: 0.6 }),
    );
    expect(v.state).toBe("insufficient_data");
  });
});

describe("banding thresholds (boundaries on both sides)", () => {
  it("exposes the thresholds as named constants", () => {
    expect(BAND_THRESHOLDS).toEqual({ low: 0.15, suspicious: 0.4, malicious: 0.75 });
  });

  it("bands are inclusive at the lower bound and exclusive above", () => {
    // benign | low boundary = 0.15
    expect(bandFor(0.1499)).toBe("benign");
    expect(bandFor(0.15)).toBe("low");
    // low | suspicious boundary = 0.40
    expect(bandFor(0.3999)).toBe("low");
    expect(bandFor(0.4)).toBe("suspicious");
    // suspicious | malicious boundary = 0.75
    expect(bandFor(0.7499)).toBe("suspicious");
    expect(bandFor(0.75)).toBe("malicious");
  });

  it("bands the extremes", () => {
    expect(bandFor(0)).toBe("benign");
    expect(bandFor(1)).toBe("malicious");
  });
});

describe("single-source inputs", () => {
  it("scores a single suspicious source as Suspicious", () => {
    const v = scored(scoreIndicator([verdict("s", "suspicious", 0.9)], weights({ s: 0.7 })));
    expect(v.score).toBe(0.5);
    expect(v.band).toBe("suspicious");
    expect(v.contributions).toHaveLength(1);
    expect(v.overrides).toEqual([]);
  });
});

describe("sharp disagreement between sources", () => {
  it("splits to Suspicious when equal-weight sources fully disagree", () => {
    // malicious(1·1) vs benign(1·1): num = 1, den = 2, score = 0.5
    const v = scored(
      scoreIndicator(
        [verdict("m", "malicious", 1), verdict("b", "benign", 1)],
        weights({ m: 1, b: 1 }),
      ),
    );
    expect(v.score).toBe(0.5);
    expect(v.band).toBe("suspicious");
  });

  it("leans to the heavier side when weights differ", () => {
    // malicious(0.9·1)=0.9 vs benign(0.1·1)=0 ; num=0.9, den=1.0, score=0.9
    const v = scored(
      scoreIndicator(
        [verdict("m", "malicious", 1), verdict("b", "benign", 1)],
        weights({ m: 0.9, b: 0.1 }),
      ),
    );
    expect(v.score).toBeCloseTo(0.9, 10);
    expect(v.band).toBe("malicious");
  });
});

describe("overrides that beat the average", () => {
  it("GreyNoise malicious forces Malicious even when the average is benign", () => {
    // Arithmetic: greynoise malicious(0.2·0.5)=0.1 ; benign(1·1)=0
    // num=0.1, den=1.1, score≈0.09 → band benign. Override lifts it to malicious.
    const v = scored(
      scoreIndicator(
        [verdict("greynoise", "malicious", 0.5), verdict("a", "benign", 1)],
        weights({ greynoise: 0.2, a: 1 }),
      ),
    );
    expect(v.band).toBe("benign");
    expect(v.effectiveBand).toBe("malicious");
    expect(v.overrides).toHaveLength(1);
    expect(v.overrides[0]).toMatchObject({ rule: "greynoise-malicious", source: "greynoise", band: "malicious" });
    expect(v.overrides[0]?.reason).toMatch(/malicious/i);
  });

  it("GreyNoise benign forces Benign even when noisy report sources push it up", () => {
    // greynoise benign(0.7·0.85)=0 to num, wc 0.595 ; abuseipdb malicious(0.6·0.8)=0.48
    // num=0.48, den=1.075, score≈0.446 → band suspicious. Override drops it to benign.
    const v = scored(
      scoreIndicator(
        [verdict("greynoise", "benign", 0.85), verdict("abuseipdb", "malicious", 0.8)],
        weights({ greynoise: 0.7, abuseipdb: 0.6 }),
      ),
    );
    expect(v.band).toBe("suspicious");
    expect(v.effectiveBand).toBe("benign");
    expect(v.overrides).toHaveLength(1);
    expect(v.overrides[0]).toMatchObject({ rule: "greynoise-benign", source: "greynoise", band: "benign" });
  });

  it("does not fire on a GreyNoise result that is not observed (non-ok status)", () => {
    const v = scored(
      scoreIndicator(
        [verdict("greynoise", "unknown", 0, "not_found"), verdict("vt", "malicious", 1)],
        weights({ greynoise: 0.7, vt: 0.9 }),
      ),
    );
    expect(v.overrides).toEqual([]);
    expect(v.effectiveBand).toBe(v.band);
  });

  it("records no overrides when no rule applies (effectiveBand equals band)", () => {
    const v = scored(
      scoreIndicator([verdict("vt", "malicious", 1)], weights({ vt: 0.9 })),
    );
    expect(v.overrides).toEqual([]);
    expect(v.effectiveBand).toBe(v.band);
  });

  it("resolves competing overrides by severity: malicious beats benign", () => {
    // Synthetic case (two GreyNoise verdicts) proving precedence, which is how a
    // future CISA KEV malicious override will win over a GreyNoise-benign scanner
    // call once that source exists. Both rules fire; the malicious band wins.
    const v = scored(
      scoreIndicator(
        [verdict("greynoise", "malicious", 0.9), verdict("greynoise", "benign", 0.85)],
        weights({ greynoise: 0.7 }),
      ),
    );
    expect(v.overrides.map((o) => o.rule)).toEqual(["greynoise-malicious", "greynoise-benign"]);
    expect(v.effectiveBand).toBe("malicious");
  });
});

describe("default weighting via the registry", () => {
  it("resolves weights from the registry when none is injected", () => {
    // VirusTotal is registered with the highest weight; a lone malicious VT
    // result scores 1.0 without any injected weightFor.
    const v = scored(scoreIndicator([verdict("virustotal", "malicious", 1)]));
    expect(v.score).toBe(1);
    expect(v.band).toBe("malicious");
  });

  it("excludes an id absent from the registry", () => {
    const v = scoreIndicator([verdict("not-a-real-source", "malicious", 1)]);
    expect(v.state).toBe("insufficient_data");
  });
});
