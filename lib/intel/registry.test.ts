import { describe, expect, it } from "vitest";
import { allSources, sourceById, sourceByIdIn, sourcesForType, sourcesSupporting } from "./registry";
import type { IntelSource } from "./types";

function fake(id: string, supports: IntelSource["supports"]): IntelSource {
  return {
    id,
    label: id,
    supports,
    needsKey: false,
    weight: 0.5,
    ttlSeconds: () => 3600,
    lookup: () =>
      Promise.resolve({
        source: id,
        status: "ok",
        assessment: "unknown",
        confidence: 0,
        signals: [],
        links: [],
        raw: null,
        fetchedAt: new Date().toISOString(),
      }),
  };
}

describe("registry pure helpers", () => {
  const list = [fake("vt", ["ip", "domain", "url", "hash"]), fake("abuseipdb", ["ip"]), fake("crtsh", ["domain"])];

  it("sourcesForType filters by supported indicator type", () => {
    expect(sourcesForType(list, "ip").map((s) => s.id)).toEqual(["vt", "abuseipdb"]);
    expect(sourcesForType(list, "domain").map((s) => s.id)).toEqual(["vt", "crtsh"]);
    expect(sourcesForType(list, "cve")).toEqual([]);
  });

  it("sourceByIdIn finds by id or returns undefined", () => {
    expect(sourceByIdIn(list, "crtsh")?.id).toBe("crtsh");
    expect(sourceByIdIn(list, "nope")).toBeUndefined();
  });
});

describe("registry bindings", () => {
  it("registers VirusTotal and resolves it by id and type", () => {
    expect(sourceById("virustotal")?.id).toBe("virustotal");
    expect(allSources().map((s) => s.id)).toContain("virustotal");
    expect(sourcesSupporting("ip").map((s) => s.id)).toContain("virustotal");
    // VirusTotal does not cover CVEs.
    expect(sourcesSupporting("cve").map((s) => s.id)).not.toContain("virustotal");
  });
});
