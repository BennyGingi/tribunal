import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { server } from "@/test/msw";
import { runSourceConformance, type ConformanceScenarios } from "../conformance";
import type { ParsedIndicator } from "../parse";
import type { KeyProvider } from "../types";
import { virustotal } from "./virustotal";

import fileRich from "./__fixtures__/virustotal-file-rich.json";
import ipSparse from "./__fixtures__/virustotal-ip-sparse.json";
import vtError from "./__fixtures__/virustotal-error.json";
import malformed from "./__fixtures__/virustotal-malformed.json";

/**
 * safe-fetch resolves the host via node:dns before connecting; mock the resolver
 * so tests make no real DNS/network call. MSW then intercepts the HTTPS request
 * itself and serves the fixtures. The pinned address is public (not blocked).
 */
vi.mock("node:dns/promises", () => ({
  lookup: vi.fn(() => Promise.resolve([{ address: "93.184.216.34", family: 4 }])),
}));

/** Register a VT v3 handler for `<path>/:id` returning `body` with `status`. */
function vt(
  path: string,
  status: number,
  body: unknown,
  capture?: (id: string) => void,
) {
  return http.get(`https://www.virustotal.com/api/v3/${path}/:id`, ({ params }) => {
    capture?.(String(params.id));
    return HttpResponse.json(body as Record<string, unknown>, { status });
  });
}

const hash = (value = "44d88612fea8a8f36de82e1278abb02f"): ParsedIndicator => ({
  type: "hash",
  value,
  original: value,
  hashKind: "md5",
});
const ip = (value = "203.0.113.7"): ParsedIndicator => ({ type: "ip", value, original: value });

const withKey: KeyProvider = () => Promise.resolve("test-key");
const noKey: KeyProvider = () => Promise.resolve(undefined);

// --- shared conformance suite ----------------------------------------------

const scenarios: ConformanceScenarios = {
  ok: {
    arrange: () => server.use(vt("files", 200, fileRich)),
    input: { indicator: hash(), getKey: withKey },
    expectedStatus: "ok",
  },
  not_found: {
    arrange: () => server.use(vt("files", 404, vtError)),
    input: { indicator: hash(), getKey: withKey },
    expectedStatus: "not_found",
  },
  rate_limited: {
    arrange: () => server.use(vt("files", 429, vtError)),
    input: { indicator: hash(), getKey: withKey },
    expectedStatus: "rate_limited",
  },
  error: {
    arrange: () => server.use(vt("files", 500, vtError)),
    input: { indicator: hash(), getKey: withKey },
    expectedStatus: "error",
  },
  // No handler: the adapter must resolve no_key without touching the network.
  no_key: {
    input: { indicator: hash(), getKey: noKey },
    expectedStatus: "no_key",
  },
};

runSourceConformance(virustotal, scenarios);

// --- mapping and outcome specifics ------------------------------------------

describe("virustotal adapter", () => {
  it("maps a rich file report to actionable signals", async () => {
    server.use(vt("files", 200, fileRich));
    const verdict = await virustotal.lookup({ indicator: hash(), getKey: withKey });

    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("malicious");
    expect(verdict.confidence).toBe(1);

    const byLabel = (label: string) => verdict.signals.find((s) => s.label === label);
    expect(byLabel("Detections")).toMatchObject({ value: "45/68", severity: "critical" });
    expect(byLabel("Suspicious engines")).toMatchObject({ value: 2, severity: "medium" });
    expect(byLabel("Community reputation")).toMatchObject({ value: -88, severity: "high" });
    expect(byLabel("Community votes")).toMatchObject({
      value: "3 harmless / 210 malicious",
      severity: "medium",
    });
    expect(byLabel("Threat label")).toMatchObject({
      value: "trojan.emotet/heur",
      severity: "high",
    });
    expect(byLabel("File")?.value).toBe("Win32 EXE — invoice_2024.exe");

    expect(verdict.links[0]?.url).toBe(
      "https://www.virustotal.com/gui/file/44d88612fea8a8f36de82e1278abb02f",
    );
    expect(verdict.raw).toEqual(fileRich);
    // The base object implies no ATT&CK technique; none should be invented.
    expect(verdict.attackTechniques).toBeUndefined();
  });

  it("handles a sparse success (200 with no analysis stats) as unknown", async () => {
    server.use(vt("ip_addresses", 200, ipSparse));
    const verdict = await virustotal.lookup({ indicator: ip(), getKey: withKey });

    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("unknown");
    expect(verdict.confidence).toBe(0);
    expect(verdict.signals).toEqual([]);
  });

  it("returns error (not no_key) when a present key is rejected", async () => {
    server.use(vt("files", 401, vtError));
    await expect(virustotal.lookup({ indicator: hash(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });

    server.use(vt("files", 403, vtError));
    await expect(virustotal.lookup({ indicator: hash(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });
  });

  it("returns error when a 200 body fails Zod parsing", async () => {
    server.use(vt("files", 200, malformed));
    await expect(virustotal.lookup({ indicator: hash(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
      assessment: "unknown",
    });
  });

  it("routes a URL indicator to urls/{base64url id}", async () => {
    let capturedId = "";
    server.use(vt("urls", 200, fileRich, (id) => (capturedId = id)));
    const url = "https://evil.example/login?next=/account";
    await virustotal.lookup({ indicator: { type: "url", value: url, original: url }, getKey: withKey });

    const expectedId = Buffer.from(url, "utf8").toString("base64url");
    expect(capturedId).toBe(expectedId);
  });
});
