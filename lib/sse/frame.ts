/**
 * Pure Server-Sent Events framing.
 *
 * No database, no env, no I/O — just string formatting, so it is unit-testable
 * in isolation from the streaming route that consumes it (app/api/enrich/stream).
 */

/**
 * Format one named SSE event frame: an `event:` line, a `data:` line carrying
 * the JSON-encoded payload, then the blank line that terminates the frame.
 */
export function sseEvent(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/**
 * Format an SSE comment frame (a line beginning with `:`). Comments are ignored
 * by EventSource clients but still traverse the connection, which is what makes
 * them useful as a keep-alive heartbeat.
 */
export function sseComment(text: string): string {
  return `: ${text}\n\n`;
}

/** The heartbeat frame that keeps idle intermediaries from dropping the stream. */
export const HEARTBEAT_FRAME = sseComment("heartbeat");
