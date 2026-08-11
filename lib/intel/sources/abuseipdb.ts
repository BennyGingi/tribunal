/**
 * AbuseIPDB (API v2) intel adapter. IP-only; a crowdsourced abuse-report
 * database. Follows the VirusTotal adapter's shape (read that first, plus
 * CLAUDE.md "Intel adapter contract"):
 *  - A pure function of `(indicator, getKey)`: no module-level state, no env or
 *    session reads. The key arrives via the injected `getKey`.
 *  - All HTTP through `safeFetch`. It never throws for an HTTP status, only for
 *    transport/SSRF failures, so status branching is ours.
 *  - The upstream body is Zod-parsed before it is mapped; every field is
 *    optional and treated as untrusted.
 *  - Every outcome — ok, not_found, no_key, rate_limited, error — returns a
 *    valid `SourceVerdict`. It never throws for an expected upstream condition.
 *
 * Endpoint (verified against docs.abuseipdb.com, API v2):
 *   GET /api/v2/check?ipAddress={ip}&maxAgeInDays={n}&verbose
 * Auth is the `Key` request header. `verbose` returns the `reports[]` array, the
 * only place report categories are exposed.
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

const ID = "abuseipdb";
const API_URL = "https://api.abuseipdb.com/api/v2/check";
const GUI_BASE = "https://www.abuseipdb.com/check";

const SUPPORTS: IndicatorType[] = ["ip"];

// How far back to aggregate reports. 90 days is a broad-but-current window; the
// score AbuseIPDB returns is already decayed over its own default window.
const MAX_AGE_DAYS = 90;

// The AbuseIPDB report-category taxonomy (docs.abuseipdb.com/#categories). Ids
// come back as integers in each report's `categories[]`; we name them for the UI.
const CATEGORY_NAMES: Record<number, string> = {
  1: "DNS Compromise",
  2: "DNS Poisoning",
  3: "Fraud Orders",
  4: "DDoS Attack",
  5: "FTP Brute-Force",
  6: "Ping of Death",
  7: "Phishing",
  8: "Fraud VoIP",
  9: "Open Proxy",
  10: "Web Spam",
  11: "Email Spam",
  12: "Blog Spam",
  13: "VPN IP",
  14: "Port Scan",
  15: "Hacking",
  16: "SQL Injection",
  17: "Spoofing",
  18: "Brute-Force",
  19: "Bad Web Bot",
  20: "Exploited Host",
  21: "Web App Attack",
  22: "SSH",
  23: "IoT Targeted",
};

// --- upstream schema (everything optional; treat the body as untrusted) ------

const reportSchema = z.object({
  categories: z.array(z.number()).optional(),
});

const dataSchema = z.object({
  ipAddress: z.string().optional(),
  isWhitelisted: z.boolean().nullable().optional(),
  abuseConfidenceScore: z.number().optional(),
  countryCode: z.string().nullable().optional(),
  usageType: z.string().nullable().optional(),
  isp: z.string().nullable().optional(),
  domain: z.string().nullable().optional(),
  isTor: z.boolean().optional(),
  totalReports: z.number().optional(),
  numDistinctUsers: z.number().optional(),
  lastReportedAt: z.string().nullable().optional(),
  reports: z.array(reportSchema).optional(),
});

// `data` is required — a 200 body without it is malformed and fails here.
const responseSchema = z.object({ data: dataSchema });

type AbuseData = z.infer<typeof dataSchema>;

// --- scoring thresholds -----------------------------------------------------

// AbuseIPDB's own confidence score is 0–100. Treat a high score as malicious and
// a mid score as suspicious; a whitelisted or unreported IP is benign.
const MALICIOUS_MIN = 75;
const SUSPICIOUS_MIN = 25;

function scoreSeverity(score: number): Severity {
  if (score >= MALICIOUS_MIN) return "critical";
  if (score >= 50) return "high";
  if (score >= SUSPICIOUS_MIN) return "medium";
  if (score > 0) return "low";
  return "info";
}

function assess(score: number, isWhitelisted: boolean): Assessment {
  if (isWhitelisted) return "benign";
  if (score >= MALICIOUS_MIN) return "malicious";
  if (score >= SUSPICIOUS_MIN) return "suspicious";
  return "benign";
}

/**
 * The abuse confidence score IS a confidence (0–100) for the graded outcomes, so
 * use it directly there. For a clean IP we still want a non-zero benign pull:
 * a whitelisted IP is a strong benign signal, an unreported one a moderate one
 * (AbuseIPDB coverage is community-limited, so absence is weaker evidence).
 */
function confidenceFor(score: number, isWhitelisted: boolean): number {
  if (isWhitelisted) return 0.7;
  if (score >= SUSPICIOUS_MIN) return Math.round(Math.min(1, score / 100) * 100) / 100;
  return 0.4;
}

/**
 * The signals an analyst acts on, not everything AbuseIPDB returns:
 *  - Abuse confidence — the headline verdict driver.
 *  - Reports — total volume and distinct reporters (many reporters > one noisy one).
 *  - Categories — what the IP was reported for (SSH brute-force vs phishing).
 *  - TOR exit — surfaced only when true; changes how you read the other signals.
 *  - Hosting — ISP / usage type / country, the network context for the IP.
 * The raw payload behind the disclosure panel carries the long tail.
 */
function buildSignals(data: AbuseData): Signal[] {
  const signals: Signal[] = [];
  const score = data.abuseConfidenceScore ?? 0;

  signals.push({
    label: "Abuse confidence",
    value: `${score}/100`,
    severity: scoreSeverity(score),
    note: "AbuseIPDB confidence that this IP is abusive.",
  });

  const total = data.totalReports ?? 0;
  if (total > 0) {
    const reporters = data.numDistinctUsers ?? 0;
    signals.push({
      label: "Reports",
      value: `${total} reports / ${reporters} reporters`,
      severity: reporters >= 5 ? "high" : reporters >= 2 ? "medium" : "low",
    });
  }

  const categories = distinctCategories(data.reports);
  if (categories.length > 0) {
    signals.push({
      label: "Report categories",
      value: categories.join(", "),
      severity: "medium",
    });
  }

  if (data.isTor) {
    signals.push({
      label: "TOR exit node",
      value: "yes",
      severity: "medium",
      note: "Traffic may be anonymized; attribution to this IP is weak.",
    });
  }

  const hosting = [data.isp, data.usageType].filter(Boolean).join(" — ");
  const network = data.countryCode ? `${hosting}${hosting ? " " : ""}(${data.countryCode})` : hosting;
  if (network) signals.push({ label: "Hosting", value: network, severity: "info" });

  return signals;
}

/** Distinct category names across all reports, in taxonomy order, unknown ids dropped. */
function distinctCategories(reports: AbuseData["reports"]): string[] {
  if (!reports || reports.length === 0) return [];
  const ids = new Set<number>();
  for (const report of reports) {
    for (const id of report.categories ?? []) ids.add(id);
  }
  return [...ids]
    .sort((a, b) => a - b)
    .map((id) => CATEGORY_NAMES[id])
    .filter((name): name is string => name !== undefined);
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

export const abuseipdb: IntelSource = {
  id: ID,
  label: "AbuseIPDB",
  supports: SUPPORTS,
  // Crowdsourced abuse reports: a strong, well-populated IP signal, but noisier
  // and narrower than VirusTotal's multi-engine consensus, so weighted below it.
  weight: 0.6,
  needsKey: true,
  // Free tier is ~1000 checks/day. Model that as the steady rate with a small
  // burst; the worker's backoff on 429 covers any overrun of the daily cap.
  rateLimit: { refillRate: 1000, intervalMs: 86_400_000, capacity: 50 },
  // IP reputation from live community reports drifts within a day; refresh often.
  ttlSeconds() {
    return 6 * 3600;
  },

  async lookup(input: LookupInput): Promise<SourceVerdict> {
    const { indicator, getKey, signal } = input;
    if (!SUPPORTS.includes(indicator.type)) return nonOk("error");

    const key = await getKey(ID);
    if (!key) return nonOk("no_key");

    const query = new URLSearchParams({
      ipAddress: indicator.value,
      maxAgeInDays: String(MAX_AGE_DAYS),
      verbose: "",
    });

    let res: Response;
    try {
      res = await safeFetch(`${API_URL}?${query.toString()}`, {
        headers: { Key: key, accept: "application/json" },
        signal,
      });
    } catch {
      // Transport/SSRF/timeout failure. Never surface the underlying detail.
      return nonOk("error");
    }

    if (res.status === 404) return nonOk("not_found");
    if (res.status === 429) return nonOk("rate_limited");
    // 401/403 (bad key), 422 (invalid param) and any 5xx / unexpected status.
    if (res.status !== 200) return nonOk("error");

    let body: unknown;
    try {
      body = await res.json();
    } catch {
      return nonOk("error");
    }

    const parsed = responseSchema.safeParse(body);
    if (!parsed.success) return nonOk("error");

    const data = parsed.data.data;
    const score = data.abuseConfidenceScore ?? 0;
    const isWhitelisted = data.isWhitelisted === true;

    return {
      source: ID,
      status: "ok",
      assessment: assess(score, isWhitelisted),
      confidence: confidenceFor(score, isWhitelisted),
      signals: buildSignals(data),
      links: [{ label: "AbuseIPDB report", url: `${GUI_BASE}/${indicator.value}` }],
      raw: body,
      fetchedAt: new Date().toISOString(),
    };
  },
};
