/**
 * GET /api/enrich/stream?id=<indicatorId> — Server-Sent Events for one
 * indicator's enrichment progress.
 *
 * Emits one `source` event as each enrichment lands, a final `verdict` event
 * once no jobs remain, then a `done` event and closes. A heartbeat comment keeps
 * intermediaries from dropping an idle connection, and a client disconnect
 * (request abort) tears the loop down cleanly.
 *
 * Progress is polled: the Neon HTTP driver cannot hold a LISTEN/NOTIFY
 * connection, so a short poll is the pragmatic choice. Runs on the Node runtime.
 */

import { createResolveStore } from "@/lib/intel/resolve-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const POLL_MS = 1_000;
const HEARTBEAT_MS = 15_000;
// Cap a single connection's lifetime; the client reconnects (EventSource does so
// automatically) rather than a serverless function running unbounded.
const MAX_STREAM_MS = 55_000;

/** Format one SSE event frame. Pure — unit tested. */
export function sseEvent(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

export function GET(req: Request): Response {
  const id = new URL(req.url).searchParams.get("id");
  if (!id) return new Response("missing id", { status: 400 });

  const store = createResolveStore();
  const encoder = new TextEncoder();
  const emitted = new Set<string>();
  const startedAt = Date.now();

  let pollTimer: ReturnType<typeof setInterval> | undefined;
  let heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  let closed = false;
  let busy = false;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const send = (chunk: string) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          finish();
        }
      };

      const finish = () => {
        if (closed) return;
        closed = true;
        if (pollTimer) clearInterval(pollTimer);
        if (heartbeatTimer) clearInterval(heartbeatTimer);
        req.signal.removeEventListener("abort", finish);
        try {
          controller.close();
        } catch {
          // already closed
        }
      };

      const tick = async () => {
        if (closed || busy) return;
        busy = true;
        try {
          const now = new Date();
          const fresh = await store.freshEnrichments(id, now);
          for (const e of fresh) {
            if (emitted.has(e.source)) continue;
            emitted.add(e.source);
            send(sseEvent("source", { source: e.source, status: e.status, tier: e.tier, verdict: e.verdict }));
          }

          const pending = await store.pendingJobSources(id);
          const timedOut = Date.now() - startedAt > MAX_STREAM_MS;
          if (pending.length === 0 || timedOut) {
            const verdict = await store.currentVerdict(id);
            send(sseEvent("verdict", verdict));
            send(sseEvent("done", { timedOut }));
            finish();
          }
        } catch {
          send(sseEvent("error", { message: "stream_error" }));
          finish();
        } finally {
          busy = false;
        }
      };

      // Abort (client disconnect) closes everything.
      req.signal.addEventListener("abort", finish);
      if (req.signal.aborted) return finish();

      heartbeatTimer = setInterval(() => send(": heartbeat\n\n"), HEARTBEAT_MS);
      pollTimer = setInterval(() => void tick(), POLL_MS);
      void tick(); // emit immediately for the all-cached case
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
