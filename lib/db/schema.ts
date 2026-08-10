import { sql } from "drizzle-orm";
import {
  index,
  integer,
  jsonb,
  numeric,
  pgEnum,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type { IndicatorType } from "@/lib/intel/parse";

/**
 * Database schema. Users plus the Auth.js (@auth/drizzle-adapter) tables, and
 * the Phase 1 enrichment domain: indicators, enrichments, enrichment_jobs,
 * verdicts. Cases and detections arrive in later phases.
 *
 * Conventions (CLAUDE.md / BUILD-PLAN.md): uuid primary keys with database
 * defaults, timestamptz for every timestamp.
 *
 * Tenancy note: the entire enrichment subsystem below is a SHARED cache keyed
 * by indicator, deliberately cross-user so a lookup anyone makes is reused and
 * quotas are not re-burned per user. None of these four tables are user-owned,
 * so none carry the `UserOwnedBrand` from lib/db/client.ts. User ownership
 * lives on cases (Phase 4), which reference these shared rows as evidence.
 */

export const userRole = pgEnum("user_role", ["demo", "user", "admin"]);

export const users = pgTable("users", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name"),
  email: text("email").notNull().unique(),
  emailVerified: timestamp("email_verified", { withTimezone: true, mode: "date" }),
  image: text("image"),
  role: userRole("role").notNull().default("user"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const accounts = pgTable(
  "accounts",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    type: text("type").notNull(),
    provider: text("provider").notNull(),
    providerAccountId: text("provider_account_id").notNull(),
    refresh_token: text("refresh_token"),
    access_token: text("access_token"),
    expires_at: integer("expires_at"),
    token_type: text("token_type"),
    scope: text("scope"),
    id_token: text("id_token"),
    session_state: text("session_state"),
  },
  (account) => [primaryKey({ columns: [account.provider, account.providerAccountId] })],
);

export const sessions = pgTable("sessions", {
  sessionToken: text("session_token").primaryKey(),
  userId: uuid("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  expires: timestamp("expires", { withTimezone: true }).notNull(),
});

export const verificationTokens = pgTable(
  "verification_tokens",
  {
    identifier: text("identifier").notNull(),
    token: text("token").notNull(),
    expires: timestamp("expires", { withTimezone: true }).notNull(),
  },
  (vt) => [primaryKey({ columns: [vt.identifier, vt.token] })],
);

// --- Enrichment domain (shared cache — not user-owned) ----------------------

// The DB indicator type enum is bound to IndicatorType from the parser so the
// two cannot drift. The guard below fails to compile if the parser adds or
// removes a type without this list being updated to match.
const INDICATOR_TYPES = ["ip", "domain", "url", "hash", "email", "cve"] as const;
type IndicatorTypesMatchSource = [IndicatorType] extends [(typeof INDICATOR_TYPES)[number]]
  ? [(typeof INDICATOR_TYPES)[number]] extends [IndicatorType]
    ? true
    : never
  : never;
const _indicatorTypesMatch: IndicatorTypesMatchSource = true;
void _indicatorTypesMatch;

export const indicatorType = pgEnum("indicator_type", INDICATOR_TYPES);

/** SourceVerdict.status — every adapter outcome, expected ones included. */
export const enrichmentStatus = pgEnum("enrichment_status", [
  "ok",
  "not_found",
  "rate_limited",
  "no_key",
  "error",
]);

/** Which tier resolved a row: seeded fixture, warm cache, or live BYOK lookup. */
export const enrichmentTier = pgEnum("enrichment_tier", ["fixture", "cache", "live"]);

/** Queue lifecycle for a single (indicator, source) enrichment job. */
export const enrichmentJobState = pgEnum("enrichment_job_state", [
  "pending",
  "running",
  "done",
  "failed",
]);

/** Banded verdict after scoring (BUILD-PLAN §5). */
export const verdictBand = pgEnum("verdict_band", ["benign", "low", "suspicious", "malicious"]);

/**
 * The canonical indicator identity. Shared across all users; `canonical_value`
 * is what the parser (lib/intel/parse.ts) produces.
 */
export const indicators = pgTable(
  "indicators",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    type: indicatorType("type").notNull(),
    value: text("value").notNull(),
    canonicalValue: text("canonical_value").notNull(),
    firstSeen: timestamp("first_seen", { withTimezone: true }).notNull().defaultNow(),
    lastSeen: timestamp("last_seen", { withTimezone: true }).notNull().defaultNow(),
  },
  // Serves the resolver's primary lookup ("do we already have this indicator?")
  // and enforces one row per canonical indicator.
  (t) => [uniqueIndex("indicators_type_canonical_key").on(t.type, t.canonicalValue)],
);

/**
 * One cached source result per (indicator, source). `normalized` is the
 * rendered SourceVerdict shape; `raw` is the untouched upstream payload for the
 * disclosure panel. `expires_at` is null for results that never expire.
 */
export const enrichments = pgTable(
  "enrichments",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    indicatorId: uuid("indicator_id")
      .notNull()
      .references(() => indicators.id, { onDelete: "cascade" }),
    source: text("source").notNull(),
    status: enrichmentStatus("status").notNull(),
    tier: enrichmentTier("tier").notNull(),
    normalized: jsonb("normalized"),
    raw: jsonb("raw"),
    fetchedAt: timestamp("fetched_at", { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
  },
  // Serves both the cache-warmth check (indicator_id + source) and the detail
  // page's "all sources for this indicator" read (indicator_id prefix). It is
  // also the upsert conflict target.
  (t) => [uniqueIndex("enrichments_indicator_source_key").on(t.indicatorId, t.source)],
);

/**
 * The Postgres-backed job queue. Drained N-at-a-time by the Vercel Cron worker
 * with an atomic claim (FOR UPDATE SKIP LOCKED). Not user-owned.
 */
export const enrichmentJobs = pgTable(
  "enrichment_jobs",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    indicatorId: uuid("indicator_id")
      .notNull()
      .references(() => indicators.id, { onDelete: "cascade" }),
    source: text("source").notNull(),
    state: enrichmentJobState("state").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    lastError: text("last_error"),
    scheduledAt: timestamp("scheduled_at", { withTimezone: true }).notNull().defaultNow(),
    lockedAt: timestamp("locked_at", { withTimezone: true }),
    lockedBy: text("locked_by"),
  },
  (t) => [
    // Serves the worker's atomic claim: WHERE state = 'pending' AND scheduled_at
    // <= now() ORDER BY scheduled_at ... FOR UPDATE SKIP LOCKED.
    index("enrichment_jobs_claim_idx").on(t.state, t.scheduledAt),
    // Serves the SSE progress endpoint reading job states for one indicator.
    index("enrichment_jobs_indicator_idx").on(t.indicatorId),
  ],
);

/**
 * The computed weighted verdict for an indicator. Transparent, not a black box:
 * `contributions` is the per-source contribution table rendered in the UI, and
 * `overrides` records any special-case override that beat the average. One
 * current verdict per indicator (upserted on recompute). Not user-owned.
 */
export const verdicts = pgTable(
  "verdicts",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    indicatorId: uuid("indicator_id")
      .notNull()
      .references(() => indicators.id, { onDelete: "cascade" }),
    score: numeric("score", { precision: 5, scale: 4 }).notNull(),
    band: verdictBand("band").notNull(),
    contributions: jsonb("contributions").notNull(),
    overrides: jsonb("overrides").notNull().default(sql`'[]'::jsonb`),
    computedAt: timestamp("computed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  // Serves the indicator detail page's verdict read and enforces one current
  // verdict per indicator (upsert conflict target).
  (t) => [uniqueIndex("verdicts_indicator_key").on(t.indicatorId)],
);
