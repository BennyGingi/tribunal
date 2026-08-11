"use client";

/**
 * The live indicator detail view.
 *
 * Server-rendered from its initial props (first paint shows whatever the cache
 * already held), then it opens the SSE stream and fills the rest in as each
 * source lands — the page never blocks on the slowest source. All the framing,
 * merging, and verdict-state maths live in the pure `detail-view` module; this
 * file is the React shell and the EventSource wiring around it.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { defang, type IndicatorType } from "@/lib/intel/parse";
import {
  applySourceEvent,
  DEFANGABLE,
  deriveVerdictView,
  doneEventSchema,
  hasPending,
  initialRows,
  sourceEventSchema,
  STATUS_COPY,
  verdictEventSchema,
  type ContributionRow,
  type KnownSource,
  type OverrideRow,
  type SourceIdentity,
  type SourceRow,
  type StoredVerdict,
  type VerdictView,
} from "@/lib/intel/detail-view";
import type { Band } from "@/lib/intel/bands";
import type { Severity, Signal, SourceVerdict } from "@/lib/intel/types";
import { VerdictChip, type VerdictBand } from "@/lib/ui/verdict-chip";

/** How many times a timed-out stream will silently reconnect before giving up. */
const MAX_RECONNECTS = 3;

export interface IndicatorDetailProps {
  indicatorId: string;
  type: IndicatorType;
  canonicalValue: string;
  sources: SourceIdentity[];
  known: KnownSource[];
  pending: string[];
  initialVerdict: StoredVerdict | null;
}

export function IndicatorDetail(props: IndicatorDetailProps) {
  const { indicatorId, type, canonicalValue, sources, known, pending, initialVerdict } = props;

  const [rows, setRows] = useState<SourceRow[]>(() => initialRows(sources, known, pending));
  const [verdict, setVerdict] = useState<StoredVerdict | null>(initialVerdict);
  const [streaming, setStreaming] = useState<boolean>(pending.length > 0);
  const [connectNonce, setConnectNonce] = useState(0);

  // Read the latest rows inside stream handlers without making them an effect dep
  // (which would tear down and reopen the connection on every landed source).
  const rowsRef = useRef(rows);
  useEffect(() => {
    rowsRef.current = rows;
  }, [rows]);
  const reconnectsRef = useRef(0);

  useEffect(() => {
    if (!streaming) return;
    const es = new EventSource(`/api/enrich/stream?id=${encodeURIComponent(indicatorId)}`);

    es.addEventListener("source", (e) => {
      const parsed = sourceEventSchema.safeParse(safeJson((e as MessageEvent).data));
      if (parsed.success) setRows((current) => applySourceEvent(current, parsed.data));
    });

    es.addEventListener("verdict", (e) => {
      const parsed = verdictEventSchema.safeParse(safeJson((e as MessageEvent).data));
      if (parsed.success) setVerdict(parsed.data);
    });

    es.addEventListener("done", (e) => {
      const parsed = doneEventSchema.safeParse(safeJson((e as MessageEvent).data));
      const timedOut = parsed.success ? parsed.data.timedOut : false;
      es.close();
      // A clean drain is finished. A timeout with work still outstanding means the
      // per-connection cap was hit, not that the sources are done — reconnect.
      if (timedOut && hasPending(rowsRef.current) && reconnectsRef.current < MAX_RECONNECTS) {
        reconnectsRef.current += 1;
        setConnectNonce((n) => n + 1);
      } else {
        setStreaming(false);
      }
    });

    es.addEventListener("error", () => {
      // Custom stream_error frame: the server gave up. The browser also fires this
      // handler on a transport drop, in which case it will reconnect on its own; we
      // only hard-stop once the connection is actually closed.
      if (es.readyState === EventSource.CLOSED) setStreaming(false);
    });

    return () => es.close();
  }, [indicatorId, streaming, connectNonce]);

  const view = useMemo(() => deriveVerdictView(verdict, streaming), [verdict, streaming]);

  const fanged = canonicalValue;
  const defanged = DEFANGABLE.has(type) ? defang(canonicalValue, type) : null;

  return (
    <div className="flex flex-col gap-8">
      <IndicatorHeader
        type={type}
        fanged={fanged}
        defanged={defanged}
        view={view}
        streaming={streaming}
      />

      {view.state === "scored" ? <ContributionTable view={view} /> : null}

      <section aria-label="Sources" className="flex flex-col gap-3">
        <h2 className="font-display text-lg text-text">Sources</h2>
        <div
          aria-live="polite"
          aria-busy={streaming}
          className="grid grid-cols-1 gap-3 md:grid-cols-2"
        >
          {rows.map((row) => (
            <SourceCard key={row.id} row={row} />
          ))}
        </div>
      </section>
    </div>
  );
}

// --- verdict header ---------------------------------------------------------

/** Map a scoring `Band` onto the chip's band type (identical names). */
function chipBand(band: Band): VerdictBand {
  return band;
}

function IndicatorHeader({
  type,
  fanged,
  defanged,
  view,
  streaming,
}: {
  type: IndicatorType;
  fanged: string;
  defanged: string | null;
  view: VerdictView;
  streaming: boolean;
}) {
  return (
    <header className="flex flex-col gap-4 rounded-lg border border-rule bg-slab p-5">
      <div className="flex flex-col gap-1">
        <span className="text-xs uppercase tracking-wide text-muted">{type}</span>
        <h1 className="break-all font-mono text-2xl font-medium text-text">{fanged}</h1>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <CopyButton label="Copy value" value={fanged} />
          {defanged ? <CopyButton label="Copy defanged" value={defanged} /> : null}
          {defanged ? (
            <code className="break-all rounded bg-ink px-2 py-1 font-mono text-xs text-muted">
              {defanged}
            </code>
          ) : null}
        </div>
      </div>

      <div className="border-t border-rule pt-4">
        {view.state === "pending" ? (
          <div className="flex items-center gap-3 text-muted">
            <Spinner />
            <span className="text-sm">Scoring — waiting on sources…</span>
          </div>
        ) : view.state === "insufficient" ? (
          <div className="flex flex-col gap-2">
            <VerdictChip band="insufficient" />
            <p className="max-w-prose text-sm text-muted">
              Not enough usable evidence to score. Every source either returned no assessment or
              could not be reached — which is not the same as a clean result.
            </p>
          </div>
        ) : (
          <ScoredHeader view={view} streaming={streaming} />
        )}
      </div>
    </header>
  );
}

function ScoredHeader({ view, streaming }: { view: Extract<VerdictView, { state: "scored" }>; streaming: boolean }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <VerdictChip band={chipBand(view.effectiveBand)} className="text-base" />
        <span className="font-mono text-2xl tabular-nums text-text">{view.score.toFixed(2)}</span>
        <span className="text-xs uppercase tracking-wide text-muted">weighted score · 0–1</span>
        {streaming ? (
          <span className="flex items-center gap-1.5 text-xs text-muted">
            <Spinner /> updating
          </span>
        ) : null}
      </div>

      {view.overridden ? <OverrideNote view={view} /> : null}
    </div>
  );
}

function OverrideNote({ view }: { view: Extract<VerdictView, { state: "scored" }> }) {
  return (
    <div className="flex flex-col gap-2 rounded border border-dashed border-rule bg-ink/50 p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted">Arithmetic band</span>
        <BandBadge band={view.arithmeticBand} />
        <span aria-hidden="true" className="text-muted">
          →
        </span>
        <span className="text-muted">Override</span>
        <BandBadge band={view.effectiveBand} />
      </div>
      <ul className="flex flex-col gap-1.5">
        {view.overrides.map((o: OverrideRow) => (
          <li key={o.rule} className="text-sm text-text">
            <span className="font-mono text-xs text-muted">{o.source}</span> — {o.reason}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A small, never-solid band label. Distinct from the header's VerdictChip. */
function BandBadge({ band }: { band: Band }) {
  const cssVar = `--color-verdict-${band}` as const;
  return (
    <span
      className="rounded border px-1.5 py-0.5 font-display text-xs capitalize"
      style={{ borderColor: `var(${cssVar})`, color: `var(${cssVar})` }}
    >
      {band}
    </span>
  );
}

// --- contribution table -----------------------------------------------------

function ContributionTable({ view }: { view: Extract<VerdictView, { state: "scored" }> }) {
  const { contributions } = view;
  if (contributions.length === 0) return null;

  const totalWeighted = contributions.reduce((s, c) => s + c.weightedConfidence, 0);
  const totalContribution = contributions.reduce((s, c) => s + c.contribution, 0);

  return (
    <section aria-label="Contribution breakdown" className="flex flex-col gap-3">
      <h2 className="font-display text-lg text-text">How the score was reached</h2>
      <div className="overflow-x-auto rounded-lg border border-rule">
        <table className="w-full min-w-[36rem] border-collapse text-sm">
          <caption className="sr-only">
            Per-source contribution to the weighted verdict score.
          </caption>
          <thead>
            <tr className="border-b border-rule text-left text-xs uppercase tracking-wide text-muted">
              <th scope="col" className="px-3 py-2 font-medium">
                Source
              </th>
              <th scope="col" className="px-3 py-2 text-right font-medium">
                Weight
              </th>
              <th scope="col" className="px-3 py-2 text-right font-medium">
                Confidence
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Assessment
              </th>
              <th scope="col" className="px-3 py-2 text-right font-medium">
                Contribution
              </th>
            </tr>
          </thead>
          <tbody>
            {contributions.map((c: ContributionRow) => (
              <tr key={c.source} className="border-b border-rule/60">
                <td className="px-3 py-2 font-mono text-text">{c.source}</td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-muted">
                  {c.weight.toFixed(2)}
                </td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-muted">
                  {c.confidence.toFixed(2)}
                </td>
                <td className="px-3 py-2">
                  <AssessmentBadge assessment={c.assessment} />
                </td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-text">
                  {c.contribution.toFixed(3)}
                </td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="text-xs text-muted">
              <td className="px-3 py-2" colSpan={2}>
                score = Σ contribution ÷ Σ (weight × confidence)
              </td>
              <td className="px-3 py-2 text-right font-mono tabular-nums" colSpan={2}>
                {totalContribution.toFixed(3)} ÷ {totalWeighted.toFixed(3)}
              </td>
              <td className="px-3 py-2 text-right font-mono tabular-nums text-text">
                = {view.score.toFixed(3)}
              </td>
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}

// --- per-source cards -------------------------------------------------------

function SourceCard({ row }: { row: SourceRow }) {
  return (
    <article className="flex flex-col gap-3 rounded-lg border border-rule bg-slab p-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="font-mono text-sm font-medium text-text">{row.label}</h3>
        <SourceStatusPill row={row} />
      </div>
      <SourceBody row={row} />
    </article>
  );
}

function SourceStatusPill({ row }: { row: SourceRow }) {
  if (row.state === "pending") {
    return (
      <span className="flex items-center gap-1.5 text-xs text-muted">
        <Spinner /> querying
      </span>
    );
  }
  if (row.state === "idle") {
    return <span className="text-xs text-muted">not queried</span>;
  }
  if (row.status === "ok" && row.verdict) {
    return <AssessmentBadge assessment={row.verdict.assessment} />;
  }
  // Any non-ok outcome (or a row whose stored verdict failed to parse). Amber, not
  // benign-blue: an excluded source must never read as a clean one.
  const copy = row.status === "ok" ? STATUS_COPY.error : STATUS_COPY[row.status];
  return (
    <span
      className="rounded border px-1.5 py-0.5 text-xs"
      style={{
        borderColor: "var(--color-verdict-suspicious)",
        color: "var(--color-verdict-suspicious)",
      }}
    >
      {copy.label}
    </span>
  );
}

function SourceBody({ row }: { row: SourceRow }) {
  if (row.state === "pending") {
    return <p className="text-sm text-muted">Waiting for this source to respond…</p>;
  }
  if (row.state === "idle") {
    return (
      <p className="text-sm text-muted">
        Not queried for this indicator. Live lookups run for signed-in analysts.
      </p>
    );
  }
  if (row.status !== "ok" || !row.verdict) {
    const copy = row.status === "ok" ? STATUS_COPY.error : STATUS_COPY[row.status];
    return <p className="text-sm text-muted">{copy.detail}</p>;
  }
  return <OkSourceBody verdict={row.verdict} />;
}

function OkSourceBody({ verdict }: { verdict: SourceVerdict }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2 text-xs text-muted">
        <span>confidence</span>
        <span className="font-mono tabular-nums text-text">{verdict.confidence.toFixed(2)}</span>
      </div>

      {verdict.signals.length > 0 ? (
        <ul className="flex flex-col gap-1.5">
          {verdict.signals.map((s, i) => (
            <SignalItem key={`${s.label}-${i}`} signal={s} />
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted">No signals reported.</p>
      )}

      {verdict.attackTechniques && verdict.attackTechniques.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {verdict.attackTechniques.map((t) => (
            <span key={t} className="rounded border border-rule px-1.5 py-0.5 font-mono text-xs text-muted">
              {t}
            </span>
          ))}
        </div>
      ) : null}

      {verdict.links.length > 0 ? (
        <div className="flex flex-wrap gap-3 text-xs">
          {verdict.links.map((l) => (
            <a
              key={l.url}
              href={l.url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-accent hover:underline"
            >
              {l.label} ↗
            </a>
          ))}
        </div>
      ) : null}

      <RawDisclosure raw={verdict.raw} />
    </div>
  );
}

/** Severity → design-token hue. `info` is neutral; the graded levels rise up the ramp. */
const SEVERITY_VAR: Record<Severity, string> = {
  info: "--color-muted",
  low: "--color-verdict-benign",
  medium: "--color-verdict-low",
  high: "--color-verdict-suspicious",
  critical: "--color-verdict-malicious",
};

function SignalItem({ signal }: { signal: Signal }) {
  const hue = `var(${SEVERITY_VAR[signal.severity]})`;
  return (
    <li className="flex items-start gap-2 text-sm">
      <span
        aria-hidden="true"
        className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
        style={{ backgroundColor: hue }}
      />
      <span className="flex flex-col">
        <span className="text-text">
          <span className="text-muted">{signal.label}:</span>{" "}
          <span className="font-mono">{String(signal.value)}</span>
        </span>
        {signal.note ? <span className="text-xs text-muted">{signal.note}</span> : null}
        <span className="sr-only">severity {signal.severity}</span>
      </span>
    </li>
  );
}

/**
 * Raw upstream payload, collapsed. Rendered as pretty-printed JSON inside a text
 * node — never as HTML — so a hostile payload cannot inject markup.
 */
function RawDisclosure({ raw }: { raw: unknown }) {
  if (raw === null || raw === undefined) return null;
  return (
    <details className="rounded border border-rule bg-ink/50">
      <summary className="cursor-pointer px-3 py-2 text-xs text-muted hover:text-text">
        Raw response
      </summary>
      <pre className="overflow-x-auto px-3 py-2 font-mono text-xs text-muted">
        {JSON.stringify(raw, null, 2)}
      </pre>
    </details>
  );
}

// --- small shared pieces ----------------------------------------------------

const ASSESSMENT_META: Record<string, { label: string; cssVar: string }> = {
  malicious: { label: "Malicious", cssVar: "--color-verdict-malicious" },
  suspicious: { label: "Suspicious", cssVar: "--color-verdict-suspicious" },
  benign: { label: "Benign", cssVar: "--color-verdict-benign" },
  unknown: { label: "Unknown", cssVar: "--color-muted" },
};

/** Per-source assessment. Outlined (never solid) so the header chip stays unique. */
function AssessmentBadge({ assessment }: { assessment: string }) {
  const meta = ASSESSMENT_META[assessment] ?? ASSESSMENT_META.unknown;
  return (
    <span
      className="rounded border px-1.5 py-0.5 text-xs"
      style={{ borderColor: `var(${meta!.cssVar})`, color: `var(${meta!.cssVar})` }}
    >
      {meta!.label}
    </span>
  );
}

function CopyButton({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => () => clearTimeout(timer.current), []);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable (insecure context / denied). Leave the label as-is.
    }
  };

  return (
    <button
      type="button"
      onClick={onCopy}
      aria-label={label}
      className="rounded border border-rule px-2 py-1 text-xs text-muted transition-colors hover:border-accent hover:text-accent"
    >
      {copied ? "Copied" : label}
    </button>
  );
}

function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="inline-block h-3 w-3 animate-spin rounded-full border border-muted border-t-transparent motion-reduce:animate-none"
    />
  );
}

/** Parse an SSE frame's data payload; returns undefined on malformed JSON. */
function safeJson(data: unknown): unknown {
  if (typeof data !== "string") return undefined;
  try {
    return JSON.parse(data);
  } catch {
    return undefined;
  }
}
