/**
 * GreyNoise Community API intel adapter. IP-only. Follows the VirusTotal
 * adapter's shape (read that first, plus CLAUDE.md "Intel adapter contract"):
 *  - A pure function of `(indicator, getKey)`: no module-level state, no env or
 *    session reads. The key arrives via the injected `getKey`.
 *  - All HTTP through `safeFetch`. It never throws for an HTTP status, only for
 *    transport/SSRF failures, so status branching is ours.
 *  - The upstream body is Zod-parsed before it is mapped; every field is
 *    optional and treated as untrusted.
 *  - Every outcome — ok, not_found, no_key, rate_limited, error — returns a
 *    valid `SourceVerdict`. It never throws for an expected upstream condition.
 *
 * Endpoint (verified against docs.greynoise.io, Community API):
 *   GET /v3/community/{ip}
 * Auth is the `key` request header. A 404 means the IP has not been observed
 * scanning the internet and is not in the RIOT (known-benign-service) data set.
 *
 * Why this source matters: its value is the classification, not a detection
 * count. GreyNoise observes internet-wide scan/crawl traffic, so a `benign`
 * classification for a known scanner (a search engine, a security scanner) is
 * real evidence the IP is not targeting us, and `malicious` is a strong positive.
 * The `noise` flag separates internet-wide background noise from a potentially
 * targeted IP. That distinction is the whole point, hence the confident mapping.
 */

import { z } from "zod";
import { safeFetch } from "@/lib/net/safe-fetch";
import type {
  Assessment,
  IndicatorType,
  IntelSource,
  LookupInput,
  Severity,
  Signal,
  SourceVerdict,
} from "../types";

const ID = "greynoise";
const API_BASE = "https://api.greynoise.io/v3/community";
const GUI_BASE = "https://viz.greynoise.io/ip";

const SUPPORTS: IndicatorType[] = ["ip"];

type Classification = "benign" | "malicious" | "unknown";

// --- upstream schema (everything optional; treat the body as untrusted) ------

const responseSchema = z.object({
  ip: z.string().optional(),
  noise: z.boolean().optional(),
  riot: z.boolean().optional(),
  classification: z.string().optional(),
  name: z.string().optional(),
  link: z.url().optional(),
  last_seen: z.string().optional(),
  message: z.string().optional(),
});

type GnData = z.infer<typeof responseSchema>;

// --- scoring -----------------------------------------------------------------

function classificationOf(data: GnData): Classification {
  if (data.classification === "malicious") return "malicious";
  if (data.classification === "benign") return "benign";
  return "unknown";
}

function assess(classification: Classification): Assessment {
  // A GreyNoise classification maps straight through: benign is a genuine benign
  // signal here, malicious a strong positive. "unknown" (observed but not
  // classified) is excluded from scoring rather than guessed at.
  return classification;
}

/**
 * Confidence is high for a definite classification and zero for `unknown`.
 * GreyNoise is authoritative on whether an observed IP is a benign scanner or a
 * malicious one, so both graded outcomes should actually move the verdict.
 */
function confidenceFor(classification: Classification): number {
  if (classification === "malicious") return 0.9;
  if (classification === "benign") return 0.85;
  return 0;
}

function classificationSeverity(classification: Classification): Severity {
  if (classification === "malicious") return "critical";
  if (classification === "benign") return "info";
  return "low";
}

/**
 * The signals an analyst acts on:
 *  - Classification — the headline: benign / malicious / unknown.
 *  - Activity — background internet noise vs. potentially targeted (the `noise`
 *    flag), the distinction GreyNoise exists to make.
 *  - Known service — RIOT membership, i.e. a common business service (benign context).
 *  - Actor — the scanner/actor name GreyNoise attributes the IP to.
 *  - Last seen — how current the observation is.
 */
function buildSignals(data: GnData, classification: Classification): Signal[] {
  const signals: Signal[] = [];

  signals.push({
    label: "Classification",
    value: classification,
    severity: classificationSeverity(classification),
    note: "GreyNoise classification of observed scan/crawl activity.",
  });

  if (typeof data.noise === "boolean") {
    signals.push({
      label: "Activity",
      value: data.noise ? "Internet background noise" : "Not internet-wide noise",
      severity: data.noise ? "low" : "medium",
      note: data.noise
        ? "Mass, untargeted internet scanning — not specific to you."
        : "Not seen mass-scanning; a hit against you may be more targeted.",
    });
  }

  if (data.riot) {
    signals.push({
      label: "Known service",
      value: "RIOT — common business service",
      severity: "info",
      note: "Belongs to a widely used benign service (e.g. a CDN or public API).",
    });
  }

  if (data.name && data.name !== "unknown") {
    signals.push({ label: "Actor", value: data.name, severity: "info" });
  }

  if (data.last_seen) {
    signals.push({ label: "Last seen", value: data.last_seen, severity: "info" });
  }

  return signals;
}

// --- verdict builders -------------------------------------------------------

type NonOkStatus = Exclude<SourceVerdict["status"], "ok">;

function nonOk(status: NonOkStatus, raw: unknown = null): SourceVerdict {
  return {
    source: ID,
    status,
    assessment: "unknown",
    confidence: 0,
    signals: [],
    links: [],
    raw,
    fetchedAt: new Date().toISOString(),
  };
}

// --- adapter ----------------------------------------------------------------

export const greynoise: IntelSource = {
  id: ID,
  label: "GreyNoise",
  supports: SUPPORTS,
  // High weight: for an IP GreyNoise has actually observed, its benign/malicious
  // call is authoritative and low-false-positive — a known scanner really should
  // pull toward benign. Just below VirusTotal because coverage is limited to IPs
  // it has seen; an unobserved IP is `not_found`, not evidence either way.
  weight: 0.7,
  needsKey: true,
  // Community tier is tightly limited (~50 lookups/day). Model that as the steady
  // rate with a small burst; the worker's backoff on 429 covers any overrun.
  rateLimit: { refillRate: 50, intervalMs: 86_400_000, capacity: 10 },
  // Classification shifts as GreyNoise re-observes an IP; a day-scale TTL keeps
  // it current without spending the tiny quota on repeats.
  ttlSeconds() {
    return 12 * 3600;
  },

  async lookup(input: LookupInput): Promise<SourceVerdict> {
    const { indicator, getKey, signal } = input;
    if (!SUPPORTS.includes(indicator.type)) return nonOk("error");

    const key = await getKey(ID);
    if (!key) return nonOk("no_key");

    let res: Response;
    try {
      res = await safeFetch(`${API_BASE}/${encodeURIComponent(indicator.value)}`, {
        headers: { key, accept: "application/json" },
        signal,
      });
    } catch {
      // Transport/SSRF/timeout failure. Never surface the underlying detail.
      return nonOk("error");
    }

    // 404 = IP not observed and not in RIOT: nothing to say, not an error.
    if (res.status === 404) return nonOk("not_found");
    if (res.status === 429) return nonOk("rate_limited");
    // 401/403 (bad or missing-tier key) and any 5xx / unexpected status.
    if (res.status !== 200) return nonOk("error");

    let body: unknown;
    try {
      body = await res.json();
    } catch {
      return nonOk("error");
    }

    const parsed = responseSchema.safeParse(body);
    if (!parsed.success) return nonOk("error");

    const data = parsed.data;
    const classification = classificationOf(data);
    const link = data.link ?? `${GUI_BASE}/${indicator.value}`;

    return {
      source: ID,
      status: "ok",
      assessment: assess(classification),
      confidence: confidenceFor(classification),
      signals: buildSignals(data, classification),
      links: [{ label: "GreyNoise report", url: link }],
      raw: body,
      fetchedAt: new Date().toISOString(),
    };
  },
};
