/**
 * Shared conformance suite. Every adapter's own `<id>.test.ts` imports
 * `runSourceConformance` and runs it against the adapter, asserting the contract
 * from CLAUDE.md: for each of the five outcomes (ok, not_found, no_key,
 * rate_limited, error) the adapter returns a schema-valid `SourceVerdict` with
 * the expected status and never throws.
 *
 * The caller supplies, per outcome, an `arrange` step (register MSW handlers,
 * choose a `KeyProvider`) and the `LookupInput` that drives the adapter into
 * that outcome. This module owns only the assertions.
 *
 * It uses Vitest's `describe`/`it`/`expect` and is therefore only ever imported
 * from test files.
 */

import { describe, expect, it } from "vitest";
import type { IntelSource, LookupInput, SourceStatus } from "./types";
import { sourceVerdictSchema } from "./types";

/** How to drive an adapter into one specific outcome. */
export interface ConformanceScenario {
  /** Arrange upstream state for this outcome (MSW handlers, etc). */
  arrange?: () => void | Promise<void>;
  /** The lookup input to pass. */
  input: LookupInput;
  /** The status the adapter must return for this scenario. */
  expectedStatus: SourceStatus;
}

/** One scenario per outcome. All five are required — the contract covers all five. */
export type ConformanceScenarios = Record<SourceStatus, ConformanceScenario>;

/**
 * Register the conformance test block for `source`. Call from inside the
 * adapter's test file.
 */
export function runSourceConformance(source: IntelSource, scenarios: ConformanceScenarios): void {
  describe(`IntelSource conformance: ${source.id}`, () => {
    for (const status of Object.keys(scenarios) as SourceStatus[]) {
      const scenario = scenarios[status];
      it(`returns a valid SourceVerdict (status="${status}") and never throws`, async () => {
        await scenario.arrange?.();

        let verdict: unknown;
        let thrown: unknown;
        try {
          verdict = await source.lookup(scenario.input);
        } catch (error) {
          thrown = error;
        }
        expect(thrown, "adapter threw for an expected upstream condition").toBeUndefined();

        const parsed = sourceVerdictSchema.safeParse(verdict);
        expect(parsed.success, parsed.success ? "" : parsed.error.message).toBe(true);
        if (!parsed.success) return;

        expect(parsed.data.source).toBe(source.id);
        expect(parsed.data.status).toBe(scenario.expectedStatus);
      });
    }
  });
}
