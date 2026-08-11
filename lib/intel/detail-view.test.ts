import { describe, expect, it } from "vitest";
import {
  applySourceEvent,
  deriveVerdictView,
  hasPending,
  initialRows,
  sourceEventSchema,
  storedVerdictSchema,
  verdictEventSchema,
  type KnownSource,
  type SourceIdentity,
  type SourceRow,
  type StoredVerdict,
} from "./detail-view";

/**
 * The pure view logic behind the indicator detail page. These assert the maths
 * and the state machine the React shell relies on, without a DOM: the three
 * verdict-header states, the initial-row seeding, the SSE event fold, and that
 * the stream frames are Zod-validated (a malformed frame must be rejected).
 */

const SOURCES: SourceIdentity[] = [
  { id: "virustotal", label: "VirusTotal" },
  { id: "abuseipdb", label: "AbuseIPDB" },
  { id: "greynoise", label: "GreyNoise" },
];

function scored(overrides: Partial<StoredVerdict> = {}): StoredVerdict {
  return {
    score: 0.82,
    band: "malicious",
    contributions: [],
    overrides: [],
    ...overrides,
  };
}

describe("deriveVerdictView", () => {
  it("is `scored` whenever a verdict exists, streaming or not", () => {
    const view = deriveVerdictView(scored(), true);
    expect(view.state).toBe("scored");
  });

  it("recomputes the arithmetic band from the raw score, independent of the effective band", () => {
    // Effective band is malicious (an override fired), but 0.5 is arithmetically suspicious.
    const view = deriveVerdictView(scored({ score: 0.5, band: "malicious" }), false);
    if (view.state !== "scored") throw new Error("expected scored");
    expect(view.arithmeticBand).toBe("suspicious");
    expect(view.effectiveBand).toBe("malicious");
    expect(view.overridden).toBe(false); // no override rows, even though bands differ
  });

  it("coerces a Postgres numeric string score to a number", () => {
    const view = deriveVerdictView(scored({ score: "0.82" }), false);
    if (view.state !== "scored") throw new Error("expected scored");
    expect(view.score).toBeCloseTo(0.82);
    expect(view.arithmeticBand).toBe("malicious");
  });

  it("marks `overridden` only when override rows are present", () => {
    const view = deriveVerdictView(
      scored({
        overrides: [
          { rule: "known-good", source: "greynoise", band: "benign", reason: "RIR-allocated scanner" },
        ],
      }),
      false,
    );
    if (view.state !== "scored") throw new Error("expected scored");
    expect(view.overridden).toBe(true);
  });

  it("is `pending` when there is no verdict and the stream is still open", () => {
    expect(deriveVerdictView(null, true).state).toBe("pending");
  });

  it("is `insufficient` when the stream has closed with no verdict — never benign", () => {
    expect(deriveVerdictView(null, false).state).toBe("insufficient");
  });
});

describe("initialRows", () => {
  it("emits one row per supported source, in registry order", () => {
    const rows = initialRows(SOURCES, [], []);
    expect(rows.map((r) => r.id)).toEqual(["virustotal", "abuseipdb", "greynoise"]);
  });

  it("seeds a cached source as `done`, an in-flight source as `pending`, the rest as `idle`", () => {
    const known: KnownSource[] = [
      { source: "virustotal", status: "ok", tier: "cache", verdict: null },
    ];
    const rows = initialRows(SOURCES, known, ["abuseipdb"]);
    expect(rows.find((r) => r.id === "virustotal")?.state).toBe("done");
    expect(rows.find((r) => r.id === "abuseipdb")?.state).toBe("pending");
    expect(rows.find((r) => r.id === "greynoise")?.state).toBe("idle");
  });

  it("prefers a cached result over a pending flag for the same source", () => {
    const known: KnownSource[] = [
      { source: "virustotal", status: "ok", tier: "cache", verdict: null },
    ];
    const rows = initialRows(SOURCES, known, ["virustotal"]);
    expect(rows.find((r) => r.id === "virustotal")?.state).toBe("done");
  });
});

describe("applySourceEvent", () => {
  const base: SourceRow[] = [
    { id: "virustotal", label: "VirusTotal", state: "pending" },
    { id: "abuseipdb", label: "AbuseIPDB", state: "idle" },
  ];

  it("resolves the matching row to `done` and leaves the others untouched", () => {
    const next = applySourceEvent(base, {
      source: "virustotal",
      status: "ok",
      tier: "live",
      verdict: null,
    });
    expect(next.find((r) => r.id === "virustotal")?.state).toBe("done");
    expect(next.find((r) => r.id === "abuseipdb")?.state).toBe("idle");
  });

  it("returns the same array reference when the event names no known source", () => {
    const next = applySourceEvent(base, {
      source: "otx",
      status: "ok",
      tier: "live",
      verdict: null,
    });
    expect(next).toBe(base);
  });
});

describe("hasPending", () => {
  it("is true while any row is pending, false once all have resolved", () => {
    expect(
      hasPending([
        { id: "a", label: "A", state: "pending" },
        { id: "b", label: "B", state: "idle" },
      ]),
    ).toBe(true);
    expect(
      hasPending([
        { id: "a", label: "A", state: "idle" },
        { id: "b", label: "B", state: "done", status: "ok", tier: "live", verdict: null },
      ]),
    ).toBe(false);
  });
});

describe("stream frame schemas", () => {
  it("parses a well-formed source event", () => {
    const parsed = sourceEventSchema.safeParse({
      source: "virustotal",
      status: "ok",
      tier: "cache",
      verdict: null,
    });
    expect(parsed.success).toBe(true);
  });

  it("rejects a source event with an unknown tier", () => {
    const parsed = sourceEventSchema.safeParse({
      source: "virustotal",
      status: "ok",
      tier: "guess",
      verdict: null,
    });
    expect(parsed.success).toBe(false);
  });

  it("defaults contributions and overrides to empty arrays when omitted", () => {
    const parsed = storedVerdictSchema.parse({ score: "0.4", band: "suspicious" });
    expect(parsed.contributions).toEqual([]);
    expect(parsed.overrides).toEqual([]);
  });

  it("accepts null as a verdict event (nothing scored yet)", () => {
    expect(verdictEventSchema.safeParse(null).success).toBe(true);
  });
});
