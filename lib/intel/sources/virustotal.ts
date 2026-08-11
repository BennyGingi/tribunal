/**
 * VirusTotal (API v3) intel adapter — the first source, and the pattern the rest
 * follow. Read alongside CLAUDE.md "Intel adapter contract".
 *
 * Shape of an adapter:
 *  - A pure function of `(indicator, getKey)`: no module-level state, no env or
 *    session reads. The key arrives via the injected `getKey`.
 *  - All HTTP through `safeFetch` (SSRF control). `safeFetch` never throws for an
 *    HTTP status, only for transport/SSRF failures, so status branching is ours.
 *  - The upstream body is Zod-parsed before it is mapped; every field is treated
 *    as optional (VT omits fields for indicators it has never seen).
 *  - Every outcome — ok, not_found, no_key, rate_limited, error — returns a valid
 *    `SourceVerdict`. It never throws for an expected upstream condition.
 *
 * Endpoints (verified against docs.virustotal.com, API v3):
 *   files/{hash} · ip_addresses/{ip} · domains/{domain} · urls/{id}
 * where the URL id is the unpadded base64url encoding of the URL. Auth is the
 * `x-apikey` request header.
 */

import { z } from "zod";
import { safeFetch } from "@/lib/net/safe-fetch";
import type { ParsedIndicator } from "../parse";
import type {
  Assessment,
  IndicatorType,
  IntelSource,
  LookupInput,
  Severity,
  Signal,
  SourceVerdict,
} from "../types";

const ID = "virustotal";
const API_BASE = "https://www.virustotal.com/api/v3";
const GUI_BASE = "https://www.virustotal.com/gui";

const SUPPORTS: IndicatorType[] = ["hash", "url", "domain", "ip"];

// --- upstream schema (everything optional; VT omits fields it has no data for)

const analysisStatsSchema = z
  .object({
    harmless: z.number().optional(),
    malicious: z.number().optional(),
    suspicious: z.number().optional(),
    undetected: z.number().optional(),
    timeout: z.number().optional(),
  })
  .optional();

const attributesSchema = z
  .object({
    last_analysis_stats: analysisStatsSchema,
    reputation: z.number().optional(),
    total_votes: z.object({ harmless: z.number().optional(), malicious: z.number().optional() }).optional(),
    popular_threat_classification: z
      .object({ suggested_threat_label: z.string().optional() })
      .optional(),
    meaningful_name: z.string().optional(),
    type_description: z.string().optional(),
    as_owner: z.string().optional(),
    asn: z.number().optional(),
    country: z.string().optional(),
  })
  .optional();

// `data` is required — a 200 body without it is malformed and fails here.
const vtResponseSchema = z.object({
  data: z.object({
    id: z.string().optional(),
    type: z.string().optional(),
    attributes: attributesSchema,
  }),
});

type VtAttributes = NonNullable<z.infer<typeof attributesSchema>>;

// --- scoring thresholds -----------------------------------------------------

// A single detection is often a false positive; require a small consensus before
// calling something outright malicious, and treat 1–2 hits as suspicious.
const MALICIOUS_MIN = 3;
// Engines needed for full confidence. VT runs ~70; a scan touching ~30 is plenty
// to trust the verdict.
const CONFIDENCE_ENGINES = 30;

function detectionSeverity(malicious: number, suspicious: number): Severity {
  if (malicious >= MALICIOUS_MIN) return "critical";
  if (malicious >= 1) return "high";
  if (suspicious >= 1) return "medium";
  return "info";
}

function assess(malicious: number, suspicious: number, engines: number): Assessment {
  if (engines === 0) return "unknown";
  if (malicious >= MALICIOUS_MIN) return "malicious";
  if (malicious >= 1 || suspicious >= 1) return "suspicious";
  return "benign";
}

function confidenceFor(engines: number): number {
  if (engines === 0) return 0;
  return Math.round(Math.min(1, engines / CONFIDENCE_ENGINES) * 100) / 100;
}

/**
 * The signals an analyst actually acts on, not everything VT returns:
 *  - Detections — the multi-engine ratio, the headline verdict driver.
 *  - Suspicious engines — surfaced only when non-zero.
 *  - Community reputation — VT's community score; strongly negative is a flag.
 *  - Community votes — human consensus, when anyone has voted malicious.
 *  - Threat label (files) — the malware family/classification, high-value triage.
 *  - File (files) — type and best-known filename for context.
 *  - Network (IPs) — ASN/owner/country, the hosting context for an IP.
 * The raw payload behind the disclosure panel carries the long tail.
 */
function buildSignals(attrs: VtAttributes, type: IndicatorType): Signal[] {
  const signals: Signal[] = [];
  const stats = attrs.last_analysis_stats ?? {};
  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  const engines =
    (stats.harmless ?? 0) + malicious + suspicious + (stats.undetected ?? 0) + (stats.timeout ?? 0);

  if (engines > 0) {
    signals.push({
      label: "Detections",
      value: `${malicious}/${engines}`,
      severity: detectionSeverity(malicious, suspicious),
      note: "Engines flagging this indicator as malicious.",
    });
  }
  if (suspicious > 0) {
    signals.push({ label: "Suspicious engines", value: suspicious, severity: "medium" });
  }

  if (typeof attrs.reputation === "number") {
    const rep = attrs.reputation;
    signals.push({
      label: "Community reputation",
      value: rep,
      severity: rep <= -20 ? "high" : rep < 0 ? "medium" : "info",
    });
  }

  const votesMalicious = attrs.total_votes?.malicious ?? 0;
  const votesHarmless = attrs.total_votes?.harmless ?? 0;
  if (votesMalicious > 0) {
    signals.push({
      label: "Community votes",
      value: `${votesHarmless} harmless / ${votesMalicious} malicious`,
      severity: votesMalicious > votesHarmless ? "medium" : "low",
    });
  }

  if (type === "hash") {
    const label = attrs.popular_threat_classification?.suggested_threat_label;
    if (label) signals.push({ label: "Threat label", value: label, severity: "high" });

    const fileFacts = [attrs.type_description, attrs.meaningful_name].filter(Boolean).join(" — ");
    if (fileFacts) signals.push({ label: "File", value: fileFacts, severity: "info" });
  }

  if (type === "ip") {
    const parts: string[] = [];
    if (typeof attrs.asn === "number") parts.push(`AS${attrs.asn}`);
    if (attrs.as_owner) parts.push(attrs.as_owner);
    const network = attrs.country ? `${parts.join(" ")}${parts.length ? " " : ""}(${attrs.country})` : parts.join(" ");
    if (network) signals.push({ label: "Network", value: network, severity: "info" });
  }

  return signals;
}

// --- request routing --------------------------------------------------------

/** The v3 object endpoint and the GUI report link for an indicator. */
function routeFor(indicator: ParsedIndicator): { url: string; gui: string } {
  switch (indicator.type) {
    case "hash":
      return { url: `${API_BASE}/files/${indicator.value}`, gui: `${GUI_BASE}/file/${indicator.value}` };
    case "ip":
      return {
        url: `${API_BASE}/ip_addresses/${indicator.value}`,
        gui: `${GUI_BASE}/ip-address/${indicator.value}`,
      };
    case "domain":
      return { url: `${API_BASE}/domains/${indicator.value}`, gui: `${GUI_BASE}/domain/${indicator.value}` };
    case "url": {
      const id = Buffer.from(indicator.value, "utf8").toString("base64url");
      return { url: `${API_BASE}/urls/${id}`, gui: `${GUI_BASE}/url/${id}` };
    }
    default:
      // Unsupported types are filtered out by the registry before we are called.
      return { url: "", gui: "" };
  }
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

export const virustotal: IntelSource = {
  id: ID,
  label: "VirusTotal",
  supports: SUPPORTS,
  // Highest weight of any source: multi-engine consensus is the most
  // authoritative single signal we have (BUILD-PLAN §5).
  weight: 0.9,
  needsKey: true,
  // Free tier is ~4 lookups/minute (and a few hundred/day — a daily cap the
  // token bucket does not model; the worker's backoff on 429 covers overrun).
  rateLimit: { refillRate: 4, intervalMs: 60_000, capacity: 4 },
  ttlSeconds(type) {
    switch (type) {
      case "hash":
        return 7 * 24 * 3600; // a file's content is immutable; its verdict rarely changes
      case "url":
        return 12 * 3600; // URL verdicts churn fastest as campaigns rotate infrastructure
      case "domain":
      case "ip":
        return 24 * 3600; // reputation and categorisation drift on a daily cadence
      default:
        return 24 * 3600;
    }
  },

  async lookup(input: LookupInput): Promise<SourceVerdict> {
    const { indicator, getKey, signal } = input;
    if (!SUPPORTS.includes(indicator.type)) return nonOk("error");

    const key = await getKey(ID);
    if (!key) return nonOk("no_key");

    const { url, gui } = routeFor(indicator);

    let res: Response;
    try {
      res = await safeFetch(url, {
        headers: { "x-apikey": key, accept: "application/json" },
        signal,
      });
    } catch {
      // Transport/SSRF/timeout failure. Never surface the underlying detail.
      return nonOk("error");
    }

    if (res.status === 404) return nonOk("not_found");
    if (res.status === 429) return nonOk("rate_limited");
    // 401/403 (bad or forbidden key) and any 5xx / unexpected status are errors.
    if (res.status !== 200) return nonOk("error");

    let body: unknown;
    try {
      body = await res.json();
    } catch {
      return nonOk("error");
    }

    const parsed = vtResponseSchema.safeParse(body);
    if (!parsed.success) return nonOk("error");

    const attrs = parsed.data.data.attributes ?? {};
    const stats = attrs.last_analysis_stats ?? {};
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const engines =
      (stats.harmless ?? 0) + malicious + suspicious + (stats.undetected ?? 0) + (stats.timeout ?? 0);

    return {
      source: ID,
      status: "ok",
      assessment: assess(malicious, suspicious, engines),
      confidence: confidenceFor(engines),
      signals: buildSignals(attrs, indicator.type),
      // No reliable ATT&CK technique is derivable from the base file/URL/IP/domain
      // object; sandbox behaviour mappings live behind a separate endpoint.
      links: [{ label: "VirusTotal report", url: gui }],
      raw: body,
      fetchedAt: new Date().toISOString(),
    };
  },
};
