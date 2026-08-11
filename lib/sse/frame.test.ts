import { describe, expect, it } from "vitest";
import { HEARTBEAT_FRAME, sseComment, sseEvent } from "./frame";

describe("sseEvent", () => {
  it("frames an event name and JSON data with a blank-line terminator", () => {
    expect(sseEvent("source", { source: "vt", status: "ok" })).toBe(
      'event: source\ndata: {"source":"vt","status":"ok"}\n\n',
    );
  });

  it("ends every frame with exactly one blank line", () => {
    expect(sseEvent("done", { timedOut: false }).endsWith("\n\n")).toBe(true);
  });

  it("puts the event on its own line before the data line", () => {
    const [eventLine, dataLine] = sseEvent("verdict", { band: "high" }).split("\n");
    expect(eventLine).toBe("event: verdict");
    expect(dataLine).toBe('data: {"band":"high"}');
  });

  it("encodes primitive and null payloads as JSON", () => {
    expect(sseEvent("ping", null)).toBe("event: ping\ndata: null\n\n");
    expect(sseEvent("ping", "hi")).toBe('event: ping\ndata: "hi"\n\n');
    expect(sseEvent("ping", 42)).toBe("event: ping\ndata: 42\n\n");
  });
});

describe("sseComment", () => {
  it("frames a comment line starting with a colon", () => {
    expect(sseComment("keepalive")).toBe(": keepalive\n\n");
  });
});

describe("HEARTBEAT_FRAME", () => {
  it("is a heartbeat comment frame", () => {
    expect(HEARTBEAT_FRAME).toBe(": heartbeat\n\n");
  });
});
