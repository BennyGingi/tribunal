import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { server } from "@/test/msw";
import { runSourceConformance, type ConformanceScenarios } from "../conformance";
import type { ParsedIndicator } from "../parse";
import type { KeyProvider } from "../types";
import { abuseipdb } from "./abuseipdb";

import ipRich from "./__fixtures__/abuseipdb-ip-rich.json";
import ipSparse from "./__fixtures__/abuseipdb-ip-sparse.json";
import whitelisted from "./__fixtures__/abuseipdb-whitelisted.json";
import apiError from "./__fixtures__/abuseipdb-error.json";
import malformed from "./__fixtures__/abuseipdb-malformed.json";

/**
 * safe-fetch resolves the host via node:dns before connecting; mock the resolver
 * so tests make no real DNS/network call. MSW then intercepts the HTTPS request
 * itself and serves the fixtures. The pinned address is public (not blocked).
 */
vi.mock("node:dns/promises", () => ({
  lookup: vi.fn(() => Promise.resolve([{ address: "93.184.216.34", family: 4 }])),
}));

/** Register an AbuseIPDB v2 check handler returning `body` with `status`. */
function check(status: number, body: unknown, capture?: (ip: string | null) => void) {
  return http.get("https://api.abuseipdb.com/api/v2/check", ({ request }) => {
    capture?.(new URL(request.url).searchParams.get("ipAddress"));
    return HttpResponse.json(body as Record<string, unknown>, { status });
  });
}

const ip = (value = "118.25.6.39"): ParsedIndicator => ({ type: "ip", value, original: value });

const withKey: KeyProvider = () => Promise.resolve("test-key");
const noKey: KeyProvider = () => Promise.resolve(undefined);

// --- shared conformance suite ----------------------------------------------

const scenarios: ConformanceScenarios = {
  ok: {
    arrange: () => server.use(check(200, ipRich)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "ok",
  },
  not_found: {
    arrange: () => server.use(check(404, apiError)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "not_found",
  },
  rate_limited: {
    arrange: () => server.use(check(429, apiError)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "rate_limited",
  },
  error: {
    arrange: () => server.use(check(500, apiError)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "error",
  },
  // No handler: the adapter must resolve no_key without touching the network.
  no_key: {
    input: { indicator: ip(), getKey: noKey },
    expectedStatus: "no_key",
  },
};

runSourceConformance(abuseipdb, scenarios);

// --- mapping and outcome specifics ------------------------------------------

describe("abuseipdb adapter", () => {
  it("declares ip-only support", () => {
    expect(abuseipdb.supports).toEqual(["ip"]);
  });

  it("maps a rich, high-score report to actionable signals", async () => {
    let capturedIp: string | null = null;
    server.use(check(200, ipRich, (v) => (capturedIp = v)));
    const verdict = await abuseipdb.lookup({ indicator: ip(), getKey: withKey });

    expect(capturedIp).toBe("118.25.6.39");
    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("malicious");
    expect(verdict.confidence).toBe(1);

    const byLabel = (label: string) => verdict.signals.find((s) => s.label === label);
    expect(byLabel("Abuse confidence")).toMatchObject({ value: "100/100", severity: "critical" });
    expect(byLabel("Reports")).toMatchObject({
      value: "42 reports / 17 reporters",
      severity: "high",
    });
    // Distinct category ids across reports (14,15,18,22) named and taxonomy-ordered.
    expect(byLabel("Report categories")?.value).toBe("Port Scan, Hacking, Brute-Force, SSH");
    expect(byLabel("Hosting")?.value).toBe(
      "Tencent Cloud Computing — Data Center/Web Hosting/Transit (CN)",
    );
    // isTor is false in the fixture, so no TOR signal is emitted.
    expect(byLabel("TOR exit node")).toBeUndefined();

    expect(verdict.links[0]?.url).toBe("https://www.abuseipdb.com/check/118.25.6.39");
    expect(verdict.raw).toEqual(ipRich);
    expect(verdict.attackTechniques).toBeUndefined();
  });

  it("treats a clean, unreported IP as benign with a moderate confidence", async () => {
    server.use(check(200, ipSparse));
    const verdict = await abuseipdb.lookup({ indicator: ip("203.0.113.7"), getKey: withKey });

    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("benign");
    expect(verdict.confidence).toBe(0.4);
    // Only the headline score signal; no reports, categories, TOR, or hosting.
    expect(verdict.signals).toHaveLength(1);
    expect(verdict.signals[0]).toMatchObject({ label: "Abuse confidence", value: "0/100", severity: "info" });
  });

  it("treats a whitelisted IP as benign with a stronger confidence", async () => {
    server.use(check(200, whitelisted));
    const verdict = await abuseipdb.lookup({ indicator: ip("8.8.8.8"), getKey: withKey });

    expect(verdict.assessment).toBe("benign");
    expect(verdict.confidence).toBe(0.7);
  });

  it("returns error (not no_key) when a present key is rejected", async () => {
    server.use(check(401, apiError));
    await expect(abuseipdb.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });

    server.use(check(403, apiError));
    await expect(abuseipdb.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });
  });

  it("returns error when a 200 body fails Zod parsing", async () => {
    server.use(check(200, malformed));
    await expect(abuseipdb.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
      assessment: "unknown",
    });
  });
});
