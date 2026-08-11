import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { server } from "@/test/msw";
import { runSourceConformance, type ConformanceScenarios } from "../conformance";
import type { ParsedIndicator } from "../parse";
import type { KeyProvider } from "../types";
import { greynoise } from "./greynoise";

import malicious from "./__fixtures__/greynoise-malicious.json";
import benign from "./__fixtures__/greynoise-benign.json";
import sparse from "./__fixtures__/greynoise-sparse.json";
import notFound from "./__fixtures__/greynoise-notfound.json";
import apiError from "./__fixtures__/greynoise-error.json";
import malformed from "./__fixtures__/greynoise-malformed.json";

/**
 * safe-fetch resolves the host via node:dns before connecting; mock the resolver
 * so tests make no real DNS/network call. MSW then intercepts the HTTPS request
 * itself and serves the fixtures. The pinned address is public (not blocked).
 */
vi.mock("node:dns/promises", () => ({
  lookup: vi.fn(() => Promise.resolve([{ address: "93.184.216.34", family: 4 }])),
}));

/** Register a GreyNoise Community handler for `/v3/community/:ip` with `body`/`status`. */
function community(status: number, body: unknown, capture?: (ip: string) => void) {
  return http.get("https://api.greynoise.io/v3/community/:ip", ({ params }) => {
    capture?.(String(params.ip));
    return HttpResponse.json(body as Record<string, unknown>, { status });
  });
}

const ip = (value = "45.155.205.233"): ParsedIndicator => ({ type: "ip", value, original: value });

const withKey: KeyProvider = () => Promise.resolve("test-key");
const noKey: KeyProvider = () => Promise.resolve(undefined);

// --- shared conformance suite ----------------------------------------------

const scenarios: ConformanceScenarios = {
  ok: {
    arrange: () => server.use(community(200, malicious)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "ok",
  },
  not_found: {
    arrange: () => server.use(community(404, notFound)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "not_found",
  },
  rate_limited: {
    arrange: () => server.use(community(429, apiError)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "rate_limited",
  },
  error: {
    arrange: () => server.use(community(500, apiError)),
    input: { indicator: ip(), getKey: withKey },
    expectedStatus: "error",
  },
  // No handler: the adapter must resolve no_key without touching the network.
  no_key: {
    input: { indicator: ip(), getKey: noKey },
    expectedStatus: "no_key",
  },
};

runSourceConformance(greynoise, scenarios);

// --- mapping and outcome specifics ------------------------------------------

describe("greynoise adapter", () => {
  it("declares ip-only support", () => {
    expect(greynoise.supports).toEqual(["ip"]);
  });

  it("maps a malicious classification to a strong positive verdict", async () => {
    let capturedIp = "";
    server.use(community(200, malicious, (v) => (capturedIp = v)));
    const verdict = await greynoise.lookup({ indicator: ip(), getKey: withKey });

    expect(capturedIp).toBe("45.155.205.233");
    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("malicious");
    expect(verdict.confidence).toBe(0.9);

    const byLabel = (label: string) => verdict.signals.find((s) => s.label === label);
    expect(byLabel("Classification")).toMatchObject({ value: "malicious", severity: "critical" });
    expect(byLabel("Activity")).toMatchObject({
      value: "Internet background noise",
      severity: "low",
    });
    expect(byLabel("Known service")).toBeUndefined();
    expect(byLabel("Actor")?.value).toBe("Mirai");
    expect(byLabel("Last seen")?.value).toBe("2026-08-09");

    expect(verdict.links[0]?.url).toBe("https://viz.greynoise.io/ip/45.155.205.233");
    expect(verdict.raw).toEqual(malicious);
  });

  it("lets a benign classification pull toward benign with real confidence", async () => {
    server.use(community(200, benign));
    const verdict = await greynoise.lookup({ indicator: ip("8.8.8.8"), getKey: withKey });

    expect(verdict.assessment).toBe("benign");
    expect(verdict.confidence).toBe(0.85);

    const byLabel = (label: string) => verdict.signals.find((s) => s.label === label);
    expect(byLabel("Classification")).toMatchObject({ value: "benign", severity: "info" });
    expect(byLabel("Known service")).toMatchObject({ severity: "info" });
  });

  it("handles an observed-but-unclassified IP as unknown, excluded from scoring", async () => {
    server.use(community(200, sparse));
    const verdict = await greynoise.lookup({ indicator: ip("203.0.113.7"), getKey: withKey });

    expect(verdict.status).toBe("ok");
    expect(verdict.assessment).toBe("unknown");
    expect(verdict.confidence).toBe(0);

    const byLabel = (label: string) => verdict.signals.find((s) => s.label === label);
    expect(byLabel("Classification")).toMatchObject({ value: "unknown", severity: "low" });
    // noise:false — a hit may be targeted, so the activity signal is elevated.
    expect(byLabel("Activity")).toMatchObject({
      value: "Not internet-wide noise",
      severity: "medium",
    });
    // No link in the sparse body: the adapter falls back to the viz URL.
    expect(verdict.links[0]?.url).toBe("https://viz.greynoise.io/ip/203.0.113.7");
  });

  it("returns not_found when the IP has not been observed (404)", async () => {
    server.use(community(404, notFound));
    await expect(
      greynoise.lookup({ indicator: ip("203.0.113.99"), getKey: withKey }),
    ).resolves.toMatchObject({ status: "not_found", assessment: "unknown" });
  });

  it("returns error (not no_key) when a present key is rejected", async () => {
    server.use(community(401, apiError));
    await expect(greynoise.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });

    server.use(community(403, apiError));
    await expect(greynoise.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
    });
  });

  it("returns error when a 200 body fails Zod parsing", async () => {
    server.use(community(200, malformed));
    await expect(greynoise.lookup({ indicator: ip(), getKey: withKey })).resolves.toMatchObject({
      status: "error",
      assessment: "unknown",
    });
  });
});
