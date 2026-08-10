# SOC Portal v2 — Architecture & Build Plan

**Name:** TRIBUNAL (chosen — verdict metaphor)
**Purpose:** Public, portfolio-grade SOC analyst workbench. Clean-room rebuild.
**Target:** Deployed on Vercel + Neon, public demo, open GitHub repo, walkable in a 20-minute interview.
**Owner:** Benny Gingihasvili
**Status:** Planning → Phase 0

---

## 1. Positioning

V1 was an internal tool aggregator: tabs of threat-intel APIs plus a phishing analyzer, used daily by a real SOC team. That's a strong story but an unshowable artifact, and "wraps 8 APIs" undersells what you actually know.

V2 makes the **workflow** the product, not the API list. An indicator or an email arrives, enrichment fans out across many sources in the background, every source's answer is normalized into a comparable shape, a transparent weighted verdict is computed, the evidence attaches to a case, and the case timeline is append-only and auditable. The intel sources are inputs to that machine, not the machine.

What each interviewer type should see within 60 seconds of the demo:

| Audience              | What convinces them                                                                |
| --------------------- | ---------------------------------------------------------------------------------- |
| SOC manager           | Realistic triage flow, verdict you can defend, report export, time saved per alert |
| Detection engineer    | Sigma library with versioning, ATT&CK coverage heatmap, normalized data model      |
| Senior/staff engineer | Job queue, source adapter interface, test suite with mocked upstreams, CI          |
| Security engineer     | SSRF guard, key handling, rate limiting, CSP, immutable audit log                  |

---

## 2. Non-negotiables

1. **Clean room.** Blank repo. No copied code, no former-employer hostnames, rule names, ConfigMaps, screenshots, sample alerts, or internal terminology. Your knowledge of analyst workflow is yours; the V1 implementation is not. Never reference the former employer's infra in the README.
2. **Every phase ships deployed.** Preview deploy on every PR, production deploy on merge to `main`. No six-week branch.
3. **Demo-safe by construction.** The public demo must work with zero API keys and must not be able to burn your quotas or be used as an attack proxy. See §4.
4. **The security posture is part of the portfolio.** A security tool with sloppy security is worse than no portfolio piece. §8 is not optional polish.
5. **English only** throughout code, comments, UI, and docs.
6. **pnpm.** Never npm.

---

## 3. Stack

| Layer          | Choice                                                                | Why                                                                                |
| -------------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Framework      | Next.js 16, App Router, TypeScript strict                             | Your strongest stack; RSC suits read-heavy detail pages                            |
| DB             | PostgreSQL on Neon                                                    | Chosen; branching is useful for preview deploys                                    |
| ORM            | Drizzle + drizzle-kit migrations                                      | Lighter than Prisma, SQL-transparent, better for the jsonb-heavy enrichment tables |
| Auth           | Auth.js v5, Drizzle adapter, GitHub OAuth + one-click demo login      | Demo login is essential for a public portfolio piece                               |
| Queue          | Postgres-backed job table + Vercel Cron worker; SSE for live progress | No extra infra, and the queue table is itself demo material                        |
| Cache / limits | Upstash Redis                                                         | Rate limiting and short-TTL response cache                                         |
| File handling  | Vercel Blob, short TTL, hash-first                                    | For `.eml` and attachment uploads                                                  |
| UI             | Tailwind v4 + shadcn/ui base, custom token layer                      | Fast, and the token layer is where the identity lives                              |
| Tables         | TanStack Table                                                        | Dense, sortable, virtualized indicator tables                                      |
| Map            | Leaflet + OpenStreetMap                                               | Same approach you used before; no API key                                          |
| Charts         | Recharts                                                              | ATT&CK heatmap + verdict breakdowns                                                |
| Validation     | Zod at every boundary                                                 | Route inputs, env vars, and every upstream API response                            |
| Tests          | Vitest + MSW (mock upstream APIs) + Playwright for two critical flows | MSW is what makes intel adapters testable without quota                            |
| CI             | GitHub Actions: typecheck, lint, test, build, `pnpm audit`, Semgrep   | Mirrors your existing checklist                                                    |

**Repo shape**

```
tribunal/
  app/
    (auth)/
    dashboard/
    indicators/[type]/[value]/
    email/                     # phishing analyzer
    cases/[id]/
    detections/[id]/
    coverage/                  # ATT&CK heatmap
    api/
      enrich/route.ts          # enqueue
      enrich/stream/route.ts   # SSE progress
      cron/worker/route.ts     # queue drain
  lib/
    intel/
      types.ts                 # IntelSource interface, SourceVerdict
      registry.ts
      sources/                 # one file per source, uniform shape
      normalize/
      score.ts                 # weighted verdict, exported + unit tested
    email/
      parse.ts
      stages/                  # one file per detection stage
    net/
      safe-fetch.ts            # SSRF guard — all outbound traffic goes here
    db/
      schema.ts
      client.ts                # db.forUser(userId) scoping
    attack/                    # cached MITRE STIX loader
  scripts/
    seed-demo.ts
    sync-attack.ts
  docs/
    ARCHITECTURE.md
    ADR/
```

---

## 4. The public-demo problem (most important decision)

A public demo that calls VirusTotal with your key is a demo that dies in a week — free tiers are small (VirusTotal public is on the order of a few requests per minute and a few hundred per day; GreyNoise Community is tighter still), and an open enrichment endpoint is an open proxy.

**Three-tier data model. Every enrichment request resolves in this order:**

1. **Fixture tier (default, no key).** A seeded corpus of ~40 realistic indicators with pre-captured, sanitized responses from every source. Anonymous visitors hit this. The UI labels it clearly: `Demo data`. Full workflow, zero quota, instant, always works.
2. **Cache tier.** The `enrichments` table with per-source TTLs (reputation ~24h, sandbox reports ~7d, GeoIP ~30d, ATT&CK ~indefinite). Any live lookup anyone makes is reused.
3. **Live tier (BYOK).** A signed-in user can paste their own API keys. Keys are held in an encrypted, httpOnly, session-scoped cookie — **never written to the database, never logged, never sent to the client after being set.** A "Bring your own key" panel with per-source status.

Your own keys exist server-side only for a small allowlist of no-key or generous sources (abuse.ch family, crt.sh, Shodan InternetDB, NVD, ip-api), behind strict per-IP rate limits.

This tiering is not a compromise — it's the single best architectural talking point in the project. "How do you build a threat intel tool that a stranger can use safely" is a real engineering question and you have a real answer.

---

## 5. Intel source catalogue

One adapter per source, all implementing the same interface. Adapters are pure functions of `(indicator, keyProvider) → SourceVerdict`, which is what makes them individually testable and parallel-delegatable to Claude Code.

```ts
type IndicatorType = "ip" | "domain" | "url" | "hash" | "email" | "cve";

interface IntelSource {
  id: string; // 'virustotal'
  label: string;
  supports: IndicatorType[];
  needsKey: boolean;
  weight: number; // contribution to verdict, 0–1
  ttlSeconds: (t: IndicatorType) => number;
  lookup(input: LookupInput): Promise<SourceVerdict>;
}

interface SourceVerdict {
  source: string;
  status: "ok" | "not_found" | "rate_limited" | "no_key" | "error";
  assessment: "malicious" | "suspicious" | "benign" | "unknown";
  confidence: number; // 0–1
  signals: Signal[]; // { label, value, severity, note? }
  attackTechniques?: string[]; // 'T1566.002'
  links: { label: string; url: string }[];
  raw: unknown; // stored, never rendered directly
  fetchedAt: string;
}
```

**Sources by indicator type** (all with usable free tiers as of last check — verify limits at build time, they move):

| Source                   | Covers                | Key?     | Notes                                                             |
| ------------------------ | --------------------- | -------- | ----------------------------------------------------------------- |
| VirusTotal               | hash, url, domain, ip | Yes      | Highest weight; multi-engine consensus                            |
| AbuseIPDB                | ip                    | Yes      | Abuse confidence score, report categories                         |
| AlienVault OTX           | all                   | Yes      | Pulse membership = campaign context                               |
| GreyNoise Community      | ip                    | Yes      | Critical signal: internet-noise scanner vs targeted               |
| URLScan.io               | url, domain           | Yes      | Screenshot + resolved resource chain                              |
| Hybrid Analysis          | hash                  | Yes      | Sandbox behaviour, dropped files                                  |
| MalwareBazaar (abuse.ch) | hash                  | Auth key | Family tagging, signatures                                        |
| URLhaus (abuse.ch)       | url, domain           | Auth key | Active malware distribution URLs                                  |
| ThreatFox (abuse.ch)     | all                   | Auth key | Community IOC search                                              |
| Shodan InternetDB        | ip                    | No       | Open ports, detected CVEs, hostnames — free, no key               |
| crt.sh                   | domain                | No       | Certificate transparency → subdomain discovery, lookalike hunting |
| ip-api / ipinfo          | ip                    | No/Yes   | GeoIP + ASN + hosting flag → Leaflet map                          |
| Google Safe Browsing     | url                   | Yes      | Browser-level reputation                                          |
| NVD                      | cve                   | Optional | You've done this in REAPER                                        |
| CISA KEV                 | cve                   | No       | Known-exploited flag — high-signal                                |
| EPSS (FIRST)             | cve                   | No       | Exploit probability score                                         |
| MITRE ATT&CK STIX        | mapping layer         | No       | Vendored from the official STIX bundle, synced by script          |

**MITRE ATT&CK is not an enrichment source.** It's a taxonomy layer: sync the official STIX bundle into `attack_techniques`, then let indicators, email stages, detections, and cases all tag techniques. That's what powers the coverage heatmap and it's the piece that reads as detection-engineering rather than analyst-tooling.

**Verdict scoring** — transparent and testable, never a black box:

```
score = Σ (source.weight × confidence × assessmentValue) / Σ (source.weight × confidence)
assessmentValue: malicious 1.0 | suspicious 0.5 | benign 0.0 | unknown → excluded
```

Then band it (`Benign / Low / Suspicious / Malicious`) with tuned thresholds, and **always render the contribution table** so an analyst can see why. Special-case overrides that beat the average: CISA KEV hit, GreyNoise "targeted", any abuse.ch active-distribution hit. Unit test the scorer hard — it's the intellectual core.

---

## 6. Data model

```
users                 id, email, name, role, created_at
cases                 id, owner_id, title, severity, status, verdict,
                      opened_at, closed_at, sla_due_at
case_events           id, case_id, actor_id, type, payload jsonb, created_at
                      -- APPEND ONLY. No update, no delete. This is the audit log.
indicators            id, type, value, canonical_value, first_seen, last_seen
                      -- unique (type, canonical_value)
case_indicators       case_id, indicator_id, role, added_by, added_at
enrichments           id, indicator_id, source, status, normalized jsonb,
                      raw jsonb, fetched_at, expires_at, tier
                      -- unique (indicator_id, source)
enrichment_jobs       id, indicator_id, source, state, attempts, last_error,
                      scheduled_at, locked_at, locked_by
verdicts              id, indicator_id, score, band, contributions jsonb,
                      overrides jsonb, computed_at
email_analyses        id, owner_id, case_id?, subject, sender, recipient,
                      headers_raw, parsed jsonb, stage_results jsonb,
                      verdict, created_at
detections            id, owner_id, slug, title, status, current_version,
                      technique_ids text[], created_at
detection_versions    id, detection_id, version, yaml, changelog, author_id,
                      created_at   -- APPEND ONLY
attack_techniques     id, name, tactics text[], description, url, is_subtechnique
```

Two patterns carried from Atlas: `db.forUser(userId)` for every query (no accidental cross-tenant reads), and append-only history tables (`case_events`, `detection_versions`) as the source of truth for anything auditable.

**Pipeline**

```
  paste / upload / bulk
          │
          ▼
  ┌───────────────┐   auto-detect type, refang, canonicalize
  │ indicator     │   (idna for domains, lowercase hashes, strip URL frags)
  │ parser        │
  └───────┬───────┘
          ▼
  ┌───────────────┐   fixture? → return    cache warm? → return
  │ resolver      │   else → enqueue one job per supporting source
  └───────┬───────┘
          ▼
  ┌───────────────┐        ┌──────────────────────┐
  │ enrichment_   │◄───────┤ Vercel Cron worker   │
  │ jobs (queue)  │        │ drain, N-at-a-time,  │
  └───────┬───────┘        │ per-source limiter,  │
          │                │ backoff on 429       │
          │                └──────────┬───────────┘
          │                           ▼
          │                    lib/net/safe-fetch  ── SSRF guard
          │                           ▼
          │                    source adapter → SourceVerdict
          ▼                           ▼
  SSE stream to UI  ◄──────────  enrichments (upsert)
  (progressive, per-source rows)      ▼
                                 score.ts → verdicts
```

The UI never blocks on the slowest source. Rows fill in as they land — same progressive behaviour you built into the V1 phishing analyzer, now generalized to everything.

---

## 7. Module specs

### 7.1 Enrichment hub

Single input that accepts anything: IP, domain, URL, hash (MD5/SHA1/SHA256), email address, CVE, or a defanged form of any of them. Bulk mode accepts a paste of mixed indicators, dedupes, and renders a live-filling table with verdict badges. Indicator detail page: verdict band + contribution table, per-source cards (collapsed to signals, "view raw" behind a disclosure), GeoIP/ASN map for IPs, related-indicator graph from shared OTX pulses and case co-occurrence, and one-click "Add to case".

Defanging is a first-class output, matching your reporting convention: `http/https → hxxp/hxxps`, all dots → `[.]`. Copy buttons for both fanged and defanged forms.

### 7.2 Phishing / email analyzer

Input: `.eml` / `.msg` upload, or raw header paste. Stages run as independent modules so each is unit-testable and each contributes to the score:

1. Auth results — SPF, DKIM, DMARC, plus **alignment** (the part most tools skip)
2. `Received` chain reconstruction, hop timing anomalies, originating IP → enrichment hub
3. Display-name vs envelope mismatch; `Reply-To` divergence
4. Return-path / envelope-from consistency
5. Lookalike domain analysis — Levenshtein against a configurable brand list, homoglyph and punycode detection
6. Domain age and registrar (RDAP), certificate history via crt.sh
7. URL extraction → per-URL enrichment, redirect chain resolution, shortener expansion
8. Attachment handling — hash → VirusTotal / MalwareBazaar; macro and OLE indicators; never execute, never render
9. HTML body inspection — hidden text, tracking pixels, form actions, obfuscated scripts
10. Language signals — urgency, credential-request patterns, authority impersonation
11. Thread-hijack indicators — `In-Reply-To` / `References` inconsistency
12. Aggregate verdict with per-stage contributions

Output includes your exact report format — **Sender, Recipient, Subject, URL (N/A if none), Verdict (Legit / Spam / Phish / Marketing)** with URLs defanged — as one-click copy plus Markdown and PDF export. Rendering email HTML is the highest-risk feature here: default to source view, and if you render at all, do it in a sandboxed iframe with a restrictive CSP and DOMPurify.

### 7.3 Cases + audit timeline

Create a case from an indicator, an email analysis, or blank. Attach indicators and analyses as evidence. Assignee, severity, status, SLA clock. The timeline is a rendering of `case_events` — every enrichment, verdict change, note, status transition, and evidence attachment, with actor and timestamp, immutable. Close a case with a verdict and rationale, then export the full report.

### 7.4 Detection library (Sigma)

YAML editor with schema validation and a live preview of parsed logic. Versioned via `detection_versions` with changelog per revision. Status lifecycle: `draft → testing → production → deprecated`. Tag ATT&CK techniques. Link detections to the cases that exercised them. Import from SigmaHQ by rule ID to seed the library.

Optional stretch: an export endpoint that hands rules to SentinelForge's translator, which turns two separate portfolio projects into one coherent story — engine plus workbench. Worth doing if time allows; not worth blocking on.

### 7.5 ATT&CK coverage

Matrix heatmap (tactics × techniques) coloured by detection coverage, with observed-technique overlay from closed cases. Click a cell → the detections covering it and the cases that hit it. This is the screen that reframes you from "SOC analyst who codes" to "detection engineer."

---

## 8. Security posture

This is the section interviewers will poke. Build it in from Phase 0, and write it up in the README.

- **SSRF guard, mandatory.** Every outbound request goes through `lib/net/safe-fetch`. Resolve DNS first, reject RFC1918 / loopback / link-local / CGNAT / IPv6 ULA / cloud metadata (169.254.169.254), re-check after each redirect to defeat DNS rebinding, cap redirects, allowlist `http`/`https` only, hard timeout, response size cap. A tool that fetches user-supplied URLs is an SSRF machine unless you do this. Unit test it with a table of hostile inputs — that test file is a portfolio artifact on its own.
- **Key handling.** Server-only. BYOK keys in an encrypted httpOnly session cookie, never persisted, never logged, redacted from error paths. Env validated by Zod at boot.
- **Rate limiting.** Per-IP on anonymous enrichment, per-user on live lookups, per-source token bucket on the worker, plus limits on auth routes.
- **File handling.** Size caps, MIME sniffing not extension trust, hash-first, Blob storage with short TTL, no execution, no archive auto-extraction.
- **Headers.** CSP with nonces, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, frame-ancestors deny.
- **Tenancy.** `db.forUser()` on every read and write. Integration test that asserts user A cannot reach user B's cases.
- **Audit.** `case_events` and `detection_versions` are append-only at the application layer and enforced with a Postgres trigger rejecting UPDATE/DELETE.
- **CI gates.** `pnpm audit`, Semgrep, typecheck, tests. Failing gate blocks merge.
- **Pre-production checklist.** Run your standing list before the first public deploy: RLS/scoping audit, XSS/DOMPurify, auth rate limiting, input sanitization, HSTS, secure httpOnly cookies, `pnpm audit`, Semgrep, nothing sensitive in localStorage, no secrets client-side.

---

## 9. Phased roadmap

Each phase ends deployed and demoable. Estimates assume focused evenings and weekends alongside the job search — compress by cutting phases, not by cutting the security work.

**Phase 0 — Foundation (3–4 days)**
Repo, Next 16 + TS strict, Tailwind v4 + token layer, Drizzle + Neon + first migration, Auth.js with GitHub OAuth and demo login, app shell and navigation, Zod env validation, `safe-fetch` with its hostile-input test suite, GitHub Actions CI, Vercel project with preview deploys, `CLAUDE.md` conventions file.
_Exit:_ an empty but deployed, authenticated, CI-green app.

**Phase 1 — Enrichment core (1.5 weeks)**
Indicator parser (detect, refang, canonicalize) with a broad test table. Schema for `indicators`, `enrichments`, `enrichment_jobs`, `verdicts`. `IntelSource` interface plus registry. Three adapters: VirusTotal, AbuseIPDB, AlienVault OTX. Job queue + cron worker + per-source limiter. SSE progress endpoint. Scorer with unit tests. Indicator detail page. Fixture tier with 15 seeded indicators.
_Exit:_ paste an IP, watch three sources fill in live, get a defensible verdict.

**Phase 2 — Breadth + map (1 week)**
Remaining adapters: GreyNoise, URLScan, Hybrid Analysis, MalwareBazaar, URLhaus, ThreatFox, Shodan InternetDB, crt.sh, GeoIP, Safe Browsing, NVD + KEV + EPSS. Bulk paste table. Leaflet GeoIP map with ASN and hosting flags. BYOK panel. Fixture corpus to 40 indicators.
_Exit:_ the threat-hunting page you actually wanted — one input, every source, one verdict.

**Phase 3 — Phishing analyzer (1.5–2 weeks)**
`.eml`/`.msg` parsing, all twelve stages as separate modules with their own tests, progressive SSE rendering, attachment pipeline, URL fan-out into the enrichment hub, report export in your exact format.
_Exit:_ upload a phishing sample, get a full staged report with defanged URLs.

**Phase 4 — Cases + timeline (1 week)**
Case CRUD, evidence attachment, append-only `case_events` with the DB trigger, assignee and SLA, close-with-verdict, Markdown/PDF report export, tenancy isolation tests.
_Exit:_ end-to-end triage — email in, indicators enriched, case opened, verdict recorded, report out.

**Phase 5 — Detections + ATT&CK (1.5 weeks)**
ATT&CK STIX sync script, technique tagging across indicators/stages/detections/cases, Sigma editor with validation and versioning, SigmaHQ import, coverage heatmap.
_Exit:_ the detection-engineering half of the story.

**Phase 6 — Demo polish (1 week)**
Three scripted demo scenarios (credential-phish campaign, C2 beacon IP, malicious attachment) seeded end-to-end with cases already populated. Guided tour on first visit. README with architecture diagram and ADRs. 90-second screen recording. Lighthouse and a11y pass. Full pre-production checklist. Empty and error states written properly.
_Exit:_ a link you can put at the top of your CV.

**Cut list if time gets tight:** SentinelForge export, related-indicator graph, PDF export (Markdown is enough), Playwright suite beyond two flows, thread-hijack stage. **Never cut:** SSRF guard, tenancy tests, scorer tests, fixture tier.

---

## 10. Tool workflow

**Claude Chat** — architecture, data model, ADRs, scorer weighting, stage logic design, plan revisions. Ask before building anything structural.

**Claude Design** — the visual system, before any UI code. Give it this brief: _dark-first analyst workbench, dense data, verdict severity as a disciplined colour language, monospace for indicators and hashes, built for someone reading it for eight hours._ Ask it for a token set (5–6 named hex values, three type roles: characterful display, clean body, monospace utility for data), then these four screens: indicator detail with contribution table, phishing staged report, case timeline, ATT&CK heatmap. Avoid the defaults — no cream-and-terracotta, and specifically avoid the near-black-plus-single-acid-accent look that every security dashboard now uses. The signature element should come from the subject: consider the verdict contribution table itself as the memorable object, or the `Received`-chain hop visualization. Export tokens as CSS custom properties into `app/globals.css`.

**Claude Code** — the bulk of implementation. It works best on this project in well-bounded units, and the adapter interface is designed to give it exactly that:

- One task per intel adapter, each with its MSW-mocked test. These are near-parallel and highly repeatable.
- One task per email analysis stage.
- Schema + migration tasks.
- The queue worker and SSE plumbing.
- `safe-fetch` plus its hostile-input test table (give it the threat model explicitly).

Write a `CLAUDE.md` at the repo root before the first session: pnpm only, strict TS no `any`, English only, adapters implement `IntelSource` and never call `fetch` directly, all outbound via `safe-fetch`, every upstream response Zod-parsed, secrets never logged, append-only tables never updated, `db.forUser()` on every query, tests colocated. Point it at this document.

**Cursor** — tight loops: UI polish against the design tokens, refactors, multi-file renames, quick inline fixes where a full agent turn is overkill.

---

## 11. README plan

The README is a portfolio artifact, not documentation. Structure: one-sentence what-it-is, the demo link, a 20-second GIF of the triage flow, the architecture diagram, "design decisions and why" (the three-tier demo model, normalized source verdicts, append-only audit, SSRF guard), the security posture section, local setup, and a short "what I'd do next" list. Interviewers read the first screen and the diagram; make both count.

---

## 12. Open decisions

1. **Name.** RESOLVED → **Tribunal** (verdict metaphor, less crowded than Argus in security tooling). Repo, package name, and UA default all use `tribunal`.
2. **Demo gating.** RESOLVED → open for fixtures, login for live lookups. Anonymous visitors hit the fixture tier with no auth; live BYOK lookups require sign-in. Enforced in the single authorization helper (Task 0.5).
3. **Custom domain.** Worth ~$12/yr for the CV link.
4. **SentinelForge integration.** Stretch goal in Phase 5, or skip and keep the projects separate?
5. **Free-tier limits.** The exact quotas above should be re-verified when Phase 2 starts; they change often and the limiter config depends on them.
