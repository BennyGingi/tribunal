/**
 * Server-side loader for the indicator detail page.
 *
 * Reads whatever is already known about an indicator so the page can render its
 * first paint without waiting on the SSE stream: the indicator identity, the
 * cached per-source results, the sources with a job still in flight, and the
 * current aggregate verdict. Everything live arrives later over the stream.
 *
 * The indicator tables are shared (not user-owned), so this uses `db.unsafe`,
 * exactly like `resolve-store.ts`. Kept in its own server module so the page can
 * stay a thin server component and the pure view logic (detail-view.ts) has no
 * database import.
 */

import { and, eq } from "drizzle-orm";
import { db } from "@/lib/db/client";
import { indicators } from "@/lib/db/schema";
import type { KnownSource, SourceIdentity, StoredVerdict, Tier } from "./detail-view";
import { storedVerdictSchema } from "./detail-view";
import { sourcesSupporting } from "./registry";
import { createResolveStore } from "./resolve-store";
import type { IndicatorType, SourceVerdict } from "./types";

// The indicator taxonomy as a runtime tuple. `types.ts` defines `IndicatorType`
// as a union only; the two assignments below fail to compile if this list drifts
// from that union in either direction, so it cannot silently fall out of sync.
const INDICATOR_TYPES = ["ip", "domain", "url", "hash", "email", "cve"] as const;
const _coversUnion: IndicatorType = null as unknown as (typeof INDICATOR_TYPES)[number];
const _coveredByUnion: (typeof INDICATOR_TYPES)[number] = null as unknown as IndicatorType;
void _coversUnion;
void _coveredByUnion;

export interface IndicatorDetail {
  indicatorId: string;
  type: IndicatorType;
  /** The canonical value — the page's source of truth for display and copy. */
  canonicalValue: string;
  /** The original token as first submitted (for reference). */
  originalValue: string;
  /** Every source this indicator type supports, in registry order. */
  sources: SourceIdentity[];
  /** Cached results already available server-side. */
  known: KnownSource[];
  /** Sources with a job still pending or running. */
  pending: string[];
  /** The current aggregate verdict, or null when none has scored yet. */
  verdict: StoredVerdict | null;
}

/** Narrow an untyped route param to a known indicator type, or null. */
export function asIndicatorType(value: string): IndicatorType | null {
  return (INDICATOR_TYPES as readonly string[]).includes(value) ? (value as IndicatorType) : null;
}

/**
 * Load the detail snapshot for `(type, canonicalValue)`, or null when the
 * indicator has never been seen (nothing to show — the page renders an empty
 * state rather than inventing data).
 */
export async function loadIndicatorDetail(
  type: IndicatorType,
  canonicalValue: string,
  database = db.unsafe,
): Promise<IndicatorDetail | null> {
  const [row] = await database
    .select({ id: indicators.id, value: indicators.value })
    .from(indicators)
    .where(and(eq(indicators.type, type), eq(indicators.canonicalValue, canonicalValue)))
    .limit(1);
  if (!row) return null;

  const store = createResolveStore(database);
  const [freshRows, pending, verdictRow] = await Promise.all([
    store.freshEnrichments(row.id, new Date()),
    store.pendingJobSources(row.id),
    store.currentVerdict(row.id),
  ]);

  const known: KnownSource[] = freshRows.map((r) => ({
    source: r.source,
    status: r.status,
    tier: r.tier as Tier,
    verdict: r.verdict as SourceVerdict | null,
  }));

  const sources: SourceIdentity[] = sourcesSupporting(type).map((s) => ({ id: s.id, label: s.label }));

  const parsedVerdict = verdictRow ? storedVerdictSchema.safeParse(verdictRow) : null;

  return {
    indicatorId: row.id,
    type,
    canonicalValue,
    originalValue: row.value,
    sources,
    known,
    pending,
    verdict: parsedVerdict?.success ? parsedVerdict.data : null,
  };
}
