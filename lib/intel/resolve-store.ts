/**
 * The production `ResolveStore` — the resolver's database port, backed by the
 * shared enrichment tables (not user-owned, hence `db.unsafe`).
 *
 * Kept in its own module so `resolve.ts` can stay free of any `env`/`db` import
 * and remain unit-testable with an injected fake. `resolve.ts` loads this lazily
 * only when no store is supplied.
 */

import { and, eq, gt, inArray, isNull, or } from "drizzle-orm";
import { db } from "@/lib/db/client";
import { enrichmentJobs, enrichments, indicators, verdicts } from "@/lib/db/schema";
import type { ResolveStore } from "./resolve";
import type { SourceVerdict } from "./types";
import { sourceVerdictSchema } from "./types";

/** Validate a stored `normalized` blob back into a SourceVerdict, or null. */
function toVerdict(normalized: unknown): SourceVerdict | null {
  const parsed = sourceVerdictSchema.safeParse(normalized);
  return parsed.success ? parsed.data : null;
}

export function createResolveStore(database = db.unsafe): ResolveStore {
  return {
    async upsertIndicator(indicator) {
      const [row] = await database
        .insert(indicators)
        .values({
          type: indicator.type,
          value: indicator.original,
          canonicalValue: indicator.value,
        })
        .onConflictDoUpdate({
          target: [indicators.type, indicators.canonicalValue],
          set: { lastSeen: new Date() },
        })
        .returning({ id: indicators.id });
      if (!row) throw new Error("indicator upsert returned no row");
      return row;
    },

    async freshEnrichments(indicatorId, now) {
      const rows = await database
        .select({
          source: enrichments.source,
          status: enrichments.status,
          tier: enrichments.tier,
          normalized: enrichments.normalized,
        })
        .from(enrichments)
        .where(
          and(
            eq(enrichments.indicatorId, indicatorId),
            or(isNull(enrichments.expiresAt), gt(enrichments.expiresAt, now)),
          ),
        );
      return rows.map((r) => ({
        source: r.source,
        status: r.status,
        tier: r.tier,
        verdict: toVerdict(r.normalized),
      }));
    },

    async pendingJobSources(indicatorId) {
      const rows = await database
        .select({ source: enrichmentJobs.source })
        .from(enrichmentJobs)
        .where(
          and(
            eq(enrichmentJobs.indicatorId, indicatorId),
            inArray(enrichmentJobs.state, ["pending", "running"]),
          ),
        );
      return rows.map((r) => r.source);
    },

    async enqueueJobs(indicatorId, sources) {
      if (sources.length === 0) return;
      await database
        .insert(enrichmentJobs)
        .values(sources.map((source) => ({ indicatorId, source })));
    },

    async currentVerdict(indicatorId) {
      const [row] = await database
        .select({
          score: verdicts.score,
          band: verdicts.band,
          contributions: verdicts.contributions,
          overrides: verdicts.overrides,
        })
        .from(verdicts)
        .where(eq(verdicts.indicatorId, indicatorId))
        .limit(1);
      return row ?? null;
    },
  };
}
