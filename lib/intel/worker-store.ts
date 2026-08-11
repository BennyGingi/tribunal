/**
 * The production `WorkerStore` — the enrichment worker's database port, backed by
 * the shared cache tables (not user-owned, hence `db.unsafe`).
 *
 * The atomic claim is the important query: a single `UPDATE … RETURNING` whose
 * target rows come from a `SELECT … FOR UPDATE SKIP LOCKED` subquery. Postgres
 * locks the selected pending rows and skips any a concurrent worker already
 * holds, so two workers running at once never claim the same job. It is one
 * statement, so it runs over the Neon HTTP driver without an explicit
 * transaction.
 */

import { and, eq, inArray, lte } from "drizzle-orm";
import { db } from "@/lib/db/client";
import { enrichmentJobs, enrichments, indicators, verdicts } from "@/lib/db/schema";
import type { IndicatorType } from "./types";
import { toStoredVerdict, type WorkerStore } from "./worker";

export function createWorkerStore(database = db.unsafe): WorkerStore {
  return {
    async claim(limit, workerId, now) {
      // Rows to claim: due, pending, oldest first — locked and skip-locked so
      // concurrent workers take disjoint sets.
      const due = database
        .select({ id: enrichmentJobs.id })
        .from(enrichmentJobs)
        .where(and(eq(enrichmentJobs.state, "pending"), lte(enrichmentJobs.scheduledAt, now)))
        .orderBy(enrichmentJobs.scheduledAt)
        .limit(limit)
        .for("update", { skipLocked: true });

      return database
        .update(enrichmentJobs)
        .set({ state: "running", lockedAt: now, lockedBy: workerId })
        .where(inArray(enrichmentJobs.id, due))
        .returning({
          id: enrichmentJobs.id,
          indicatorId: enrichmentJobs.indicatorId,
          source: enrichmentJobs.source,
          attempts: enrichmentJobs.attempts,
        });
    },

    async indicator(indicatorId) {
      const [row] = await database
        .select({
          type: indicators.type,
          value: indicators.value,
          canonicalValue: indicators.canonicalValue,
        })
        .from(indicators)
        .where(eq(indicators.id, indicatorId))
        .limit(1);
      return row ? { ...row, type: row.type as IndicatorType } : null;
    },

    async upsertEnrichment(e) {
      await database
        .insert(enrichments)
        .values({
          indicatorId: e.indicatorId,
          source: e.source,
          status: e.status,
          tier: "live",
          normalized: e.normalized,
          raw: e.raw,
          fetchedAt: e.fetchedAt,
          expiresAt: e.expiresAt,
        })
        .onConflictDoUpdate({
          target: [enrichments.indicatorId, enrichments.source],
          set: {
            status: e.status,
            tier: "live",
            normalized: e.normalized,
            raw: e.raw,
            fetchedAt: e.fetchedAt,
            expiresAt: e.expiresAt,
          },
        });
    },

    async finishJob(jobId) {
      await database
        .update(enrichmentJobs)
        .set({ state: "done", lockedAt: null, lockedBy: null })
        .where(eq(enrichmentJobs.id, jobId));
    },

    async retryJob(jobId, scheduledAt, attempts, lastError) {
      await database
        .update(enrichmentJobs)
        .set({ state: "pending", scheduledAt, attempts, lastError, lockedAt: null, lockedBy: null })
        .where(eq(enrichmentJobs.id, jobId));
    },

    async failJob(jobId, attempts, lastError) {
      await database
        .update(enrichmentJobs)
        .set({ state: "failed", attempts, lastError, lockedAt: null, lockedBy: null })
        .where(eq(enrichmentJobs.id, jobId));
    },

    async enrichmentVerdicts(indicatorId) {
      const rows = await database
        .select({ normalized: enrichments.normalized })
        .from(enrichments)
        .where(eq(enrichments.indicatorId, indicatorId));
      return rows
        .map((r) => toStoredVerdict(r.normalized))
        .filter((v): v is NonNullable<typeof v> => v !== null);
    },

    async upsertVerdict(v) {
      await database
        .insert(verdicts)
        .values({
          indicatorId: v.indicatorId,
          score: v.score.toFixed(4),
          band: v.band,
          contributions: v.contributions,
          overrides: v.overrides,
        })
        .onConflictDoUpdate({
          target: [verdicts.indicatorId],
          set: {
            score: v.score.toFixed(4),
            band: v.band,
            contributions: v.contributions,
            overrides: v.overrides,
            computedAt: new Date(),
          },
        });
    },
  };
}
