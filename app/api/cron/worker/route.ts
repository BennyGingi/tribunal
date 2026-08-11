/**
 * GET/POST /api/cron/worker — drain one batch of the enrichment job queue.
 *
 * Invoked by Vercel Cron on the schedule in `vercel.json`. Protected by a shared
 * secret: Vercel sends `Authorization: Bearer <CRON_SECRET>`, and when the secret
 * is unset the route rejects every request (fail closed). The claim is atomic and
 * the writes are upserts, so this is idempotent and safe to run concurrently.
 *
 * Runs on the Node runtime (Postgres access) and is always dynamic.
 */

import { timingSafeEqual } from "node:crypto";
import { env } from "@/lib/env";
import { defaultWorkerDeps, processJobs } from "@/lib/intel/worker";
import { createWorkerStore } from "@/lib/intel/worker-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Constant-time compare of the presented bearer against the configured secret. */
function authorized(req: Request): boolean {
  const secret = env.CRON_SECRET;
  if (!secret) return false; // no secret configured → locked
  const header = req.headers.get("authorization") ?? "";
  const expected = `Bearer ${secret}`;
  const a = Buffer.from(header);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function handle(req: Request): Promise<Response> {
  if (!authorized(req)) {
    return new Response("Unauthorized", { status: 401 });
  }
  const summary = await processJobs(defaultWorkerDeps(createWorkerStore()));
  return Response.json(summary);
}

export const GET = handle;
export const POST = handle;
