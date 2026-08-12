/**
 * POST /api/enrich — resolve one indicator.
 *
 * Parses a raw string into an indicator, resolves it (fixture → cache → enqueue
 * live jobs), and returns the indicator id plus current state. Rate limited per
 * IP for anonymous callers and per user otherwise. Demo and anonymous callers
 * may read the fixture and cache tiers but never create live jobs — enforced via
 * `can(viewer, "create_live_job")` from lib/auth, the single authority.
 *
 * Runs on the Node runtime (it reaches Postgres) and is always dynamic.
 */

import { Ratelimit } from "@upstash/ratelimit";
import { after } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { can, type Viewer } from "@/lib/auth/authorize";
import {
  createRateLimiter,
  createRedisFromEnv,
  FAILOPEN_WARNING,
  type RateLimitResult,
} from "@/lib/auth/rate-limit";
import { parseIndicator } from "@/lib/intel/parse";
import { resolveIndicator } from "@/lib/intel/resolve";
import { defaultWorkerDeps, processJobs } from "@/lib/intel/worker";
import { createWorkerStore } from "@/lib/intel/worker-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const bodySchema = z.object({ q: z.string().min(1).max(2048) });

// Enrich quota: generous enough for interactive triage, tight enough to blunt
// scripted abuse. Shared Upstash window when configured, per-instance fallback
// otherwise (mirrors the sign-in limiter's degradation).
const ENRICH_LIMIT = 20;
const ENRICH_WINDOW_MS = 60_000;

let enrichLimiter: ((key: string) => Promise<RateLimitResult>) | null = null;

function getEnrichLimiter(): (key: string) => Promise<RateLimitResult> {
  if (enrichLimiter) return enrichLimiter;
  const redis = createRedisFromEnv();
  if (redis) {
    const rl = new Ratelimit({
      redis,
      limiter: Ratelimit.slidingWindow(ENRICH_LIMIT, `${ENRICH_WINDOW_MS} ms`),
      prefix: "tribunal:enrich",
      analytics: false,
    });
    // Fail open on backend error, warning once — a limiter outage must never
    // 500 the enrich endpoint it protects (mirrors createUpstashLimiter).
    let warned = false;
    enrichLimiter = async (key) => {
      try {
        const { success, remaining, reset } = await rl.limit(key);
        return { ok: success, remaining, resetAt: reset };
      } catch (error) {
        if (!warned) {
          warned = true;
          console.warn(FAILOPEN_WARNING, error instanceof Error ? error.message : error);
        }
        return { ok: true, remaining: ENRICH_LIMIT, resetAt: Date.now() + ENRICH_WINDOW_MS };
      }
    };
  } else {
    const check = createRateLimiter({ limit: ENRICH_LIMIT, windowMs: ENRICH_WINDOW_MS });
    enrichLimiter = (key) => Promise.resolve(check(key));
  }
  return enrichLimiter;
}

/** Platform-normalized client IP (see proxy.ts for why x-real-ip, not XFF). */
function clientIp(req: Request): string {
  return req.headers.get("x-real-ip") ?? "unknown";
}

export async function POST(req: Request): Promise<Response> {
  const raw = await req.json().catch(() => null);
  const body = bodySchema.safeParse(raw);
  if (!body.success) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  const indicator = parseIndicator(body.data.q);
  if (!indicator) {
    return Response.json({ error: "unrecognized_indicator" }, { status: 422 });
  }

  const session = await auth();
  const viewer: Viewer = session?.user ? { role: session.user.role } : null;

  const key = session?.user ? `user:${session.user.id}` : `ip:${clientIp(req)}`;
  const limit = await getEnrichLimiter()(key);
  if (!limit.ok) {
    return Response.json(
      { error: "rate_limited" },
      {
        status: 429,
        headers: { "Retry-After": String(Math.max(0, Math.ceil((limit.resetAt - Date.now()) / 1000))) },
      },
    );
  }

  const enqueueLive = can(viewer, "create_live_job");
  const result = await resolveIndicator(indicator, { enqueueLive });

  // Kick the worker to drain what we just enqueued, so results land in seconds
  // instead of waiting for the next cron tick. Fire-and-forget: `after` runs it
  // once the response is on the wire, and the catch swallows any failure so a
  // worker error can never turn a successful enqueue into a failed request. The
  // cron in vercel.json remains the safety net for stragglers.
  if (enqueueLive && result.pending.length > 0) {
    after(async () => {
      try {
        await processJobs(defaultWorkerDeps(createWorkerStore()));
      } catch {
        // best-effort drain; the cron will pick up anything left behind
      }
    });
  }

  return Response.json({
    indicatorId: result.indicatorId,
    type: result.type,
    canonicalValue: result.canonicalValue,
    known: result.known,
    pending: result.pending,
    verdict: result.verdict,
    live: enqueueLive,
  });
}
