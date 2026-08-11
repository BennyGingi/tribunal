/**
 * The intel source contract. This module is the single definition of the shapes
 * every adapter speaks: the indicator taxonomy, the normalized `SourceVerdict`
 * an adapter returns for every outcome, the `Signal` rows the UI renders, and
 * the `IntelSource` interface itself.
 *
 * Design decisions worth knowing:
 *  - `IndicatorType` / `HashKind` live here, not in `parse.ts`. The parser
 *    re-exports them so existing importers are unaffected, and the DB enum in
 *    `lib/db/schema.ts` binds to `IndicatorType` from here via a compile-time
 *    drift guard.
 *  - `SourceVerdict` and `Signal` have Zod schemas, so adapter output is
 *    validated in the conformance suite and at the storage boundary. Upstream
 *    shapes are untrusted; a `SourceVerdict` that fails its schema is a bug we
 *    want to catch before it reaches the `enrichments` table.
 *  - An adapter never reads env or a session directly. It receives a
 *    `KeyProvider` (`getKey(sourceId)`) via `LookupInput`; see `keys.ts`.
 */

import { z } from "zod";
import type { ParsedIndicator } from "./parse";

/** The indicator taxonomy. Single definition; `parse.ts` re-exports these. */
export type IndicatorType = "ip" | "domain" | "url" | "hash" | "email" | "cve";
export type HashKind = "md5" | "sha1" | "sha256";

/**
 * Signal severity. `info` is neutral context (a GeoIP city, an ASN); the graded
 * levels feed the verdict and drive the row colour in the UI.
 */
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

/**
 * Every adapter outcome, expected ones included. Kept in the same order as the
 * `enrichment_status` DB enum (lib/db/schema.ts). An adapter returns one of
 * these for every call and never throws for an expected upstream condition.
 */
export const SOURCE_STATUSES = ["ok", "not_found", "rate_limited", "no_key", "error"] as const;
export type SourceStatus = (typeof SOURCE_STATUSES)[number];

/** The adapter's normalized read of the indicator. `unknown` is excluded from scoring. */
export const ASSESSMENTS = ["malicious", "suspicious", "benign", "unknown"] as const;
export type Assessment = (typeof ASSESSMENTS)[number];

/** A single normalized fact from a source. The UI renders these, never `raw`. */
export const signalSchema = z.object({
  label: z.string().min(1),
  value: z.union([z.string(), z.number()]),
  severity: z.enum(SEVERITIES),
  note: z.string().optional(),
});
export type Signal = z.infer<typeof signalSchema>;

/**
 * The normalized result of one source lookup. This is what an adapter returns,
 * what the scorer consumes, and (as `normalized`) what the `enrichments` table
 * stores. `raw` is the untouched upstream payload for the disclosure panel and
 * is never rendered directly.
 */
export const sourceVerdictSchema = z.object({
  source: z.string().min(1),
  status: z.enum(SOURCE_STATUSES),
  assessment: z.enum(ASSESSMENTS),
  confidence: z.number().min(0).max(1),
  signals: z.array(signalSchema),
  // ATT&CK technique ids, e.g. "T1566" or "T1566.002".
  attackTechniques: z.array(z.string().regex(/^T\d{4}(?:\.\d{3})?$/)).optional(),
  links: z.array(z.object({ label: z.string().min(1), url: z.url() })),
  raw: z.unknown(),
  fetchedAt: z.iso.datetime(),
});
export type SourceVerdict = z.infer<typeof sourceVerdictSchema>;

/**
 * Resolves the API key for a source, or `undefined` when none is available.
 * Adapters call `getKey(this.id)` and MUST NOT read `process.env` or a session
 * directly — that indirection is what lets the worker inject a server-env key
 * for allowlisted sources and a BYOK session key for signed-in users. See
 * `keys.ts` for the two implementations.
 */
export type KeyProvider = (sourceId: string) => Promise<string | undefined>;

/** Everything an adapter needs to perform one lookup. */
export interface LookupInput {
  /** The canonicalized indicator (type + canonical value), from `parse.ts`. */
  indicator: ParsedIndicator;
  /** Key resolver. The adapter passes its own id. */
  getKey: KeyProvider;
  /** Optional cancellation/timeout signal, forwarded to `safe-fetch`. */
  signal?: AbortSignal;
}

/**
 * A per-source token-bucket configuration. Declared by a source (so a source
 * that knows its own quota carries it) and consulted by the worker's limiter in
 * `rate-limit.ts`. Quotas move; re-verify at Phase 2 (BUILD-PLAN §12).
 */
export interface TokenBucketConfig {
  /** Tokens replenished per `intervalMs`. */
  refillRate: number;
  /** The refill interval, in milliseconds. */
  intervalMs: number;
  /** Bucket capacity — the maximum burst. */
  capacity: number;
}

/**
 * The contract every source in `lib/intel/sources/` implements. An adapter is a
 * pure function of its inputs plus the injected `getKey`: no module-level state,
 * no global config reads. See CLAUDE.md "Intel adapter contract".
 */
export interface IntelSource {
  /** Stable machine id, e.g. "virustotal". Used as the registry key and cache key. */
  id: string;
  /** Human label for the UI. */
  label: string;
  /** Indicator types this source can be asked about. */
  supports: IndicatorType[];
  /** Whether a key is required for a live lookup. */
  needsKey: boolean;
  /** Contribution to the weighted verdict, 0–1 (BUILD-PLAN §5). */
  weight: number;
  /** Cache TTL for a result of the given indicator type, in seconds. */
  ttlSeconds: (t: IndicatorType) => number;
  /** Optional per-source rate limit; the worker falls back to a default. */
  rateLimit?: TokenBucketConfig;
  /** Perform one lookup. Returns a `SourceVerdict` for every outcome; never throws for an expected upstream condition. */
  lookup(input: LookupInput): Promise<SourceVerdict>;
}
