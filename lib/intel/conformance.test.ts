import { describe, expect, it } from "vitest";
import { runSourceConformance, type ConformanceScenarios } from "./conformance";
import type { ParsedIndicator } from "./parse";
import type { IntelSource, KeyProvider, LookupInput, SourceStatus, SourceVerdict } from "./types";

/**
 * A controllable fake adapter, used to prove the conformance harness itself.
 * It reads the outcome from the indicator value, and returns `no_key` whenever
 * `getKey` resolves nothing (the real precedence an adapter uses). It never
 * throws — that is the property the harness asserts.
 */
const fakeSource: IntelSource = {
  id: "fake",
  label: "Fake",
  supports: ["ip"],
  needsKey: true,
  weight: 0.5,
  ttlSeconds: () => 3600,
  async lookup({ indicator, getKey }: LookupInput): Promise<SourceVerdict> {
    const base = {
      source: "fake",
      assessment: "unknown" as const,
      confidence: 0,
      signals: [],
      links: [],
      raw: null,
      fetchedAt: new Date().toISOString(),
    };
    const key = await getKey("fake");
    if (!key) return { ...base, status: "no_key" };
    return { ...base, status: indicator.value as SourceStatus };
  },
};

const ip = (value: string): ParsedIndicator => ({ type: "ip", value, original: value });
const withKey: KeyProvider = () => Promise.resolve("secret");
const noKey: KeyProvider = () => Promise.resolve(undefined);

const scenarios: ConformanceScenarios = {
  ok: { input: { indicator: ip("ok"), getKey: withKey }, expectedStatus: "ok" },
  not_found: { input: { indicator: ip("not_found"), getKey: withKey }, expectedStatus: "not_found" },
  rate_limited: {
    input: { indicator: ip("rate_limited"), getKey: withKey },
    expectedStatus: "rate_limited",
  },
  error: { input: { indicator: ip("error"), getKey: withKey }, expectedStatus: "error" },
  no_key: { input: { indicator: ip("ok"), getKey: noKey }, expectedStatus: "no_key" },
};

runSourceConformance(fakeSource, scenarios);

describe("runSourceConformance (harness self-check)", () => {
  it("covers every SourceStatus outcome", () => {
    const outcomes = Object.values(scenarios).map((s) => s.expectedStatus).sort();
    expect(outcomes).toEqual(["error", "no_key", "not_found", "ok", "rate_limited"]);
  });
});
