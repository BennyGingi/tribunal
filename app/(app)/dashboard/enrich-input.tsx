"use client";

/**
 * Dashboard enrichment input — the product's front door.
 *
 * A single field that accepts any indicator form (IP, domain, URL, hash, email,
 * CVE) fanged or defanged. It runs the same `parseIndicator` the server uses to
 * give live type feedback as the analyst types, then POSTs the raw string to
 * `/api/enrich` and navigates to the canonical detail page the server resolved.
 *
 * The client parse is feedback and a fast-fail guard only; the server is the
 * authority on `(type, canonicalValue)`, so navigation uses the response, never
 * the locally-parsed value.
 *
 * Bulk paste is Phase 2 — this is deliberately one indicator at a time.
 */

import { useRouter } from "next/navigation";
import { useMemo, useState, type FormEvent } from "react";
import { parseIndicator, type IndicatorType } from "@/lib/intel/parse";

const ACCEPTED_FORMS = "an IP, domain, URL, file hash, email, or CVE — fanged or defanged";

const TYPE_LABEL: Record<IndicatorType, string> = {
  ip: "IP address",
  domain: "Domain",
  url: "URL",
  hash: "File hash",
  email: "Email",
  cve: "CVE",
};

/** Map a non-2xx enrich response to analyst-facing copy. Bodies are not trusted. */
function errorForStatus(status: number): string {
  switch (status) {
    case 422:
      return `Not a recognized indicator. Enter ${ACCEPTED_FORMS}.`;
    case 429:
      return "Enrichment rate limit reached. Wait a minute and try again.";
    case 400:
      return "That request could not be read. Check the value and try again.";
    default:
      return "Enrichment failed. Try again in a moment.";
  }
}

interface EnrichResponse {
  type: IndicatorType;
  canonicalValue: string;
}

export function EnrichInput() {
  const router = useRouter();
  const [value, setValue] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const trimmed = value.trim();
  const detected = useMemo(
    () => (trimmed === "" ? null : parseIndicator(trimmed)),
    [trimmed],
  );

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    setError(null);

    const indicator = parseIndicator(trimmed);
    if (!indicator) {
      setError(`Not a recognized indicator. Enter ${ACCEPTED_FORMS}.`);
      return;
    }

    setPending(true);
    try {
      const res = await fetch("/api/enrich", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ q: trimmed }),
      });

      if (!res.ok) {
        setError(errorForStatus(res.status));
        setPending(false);
        return;
      }

      const data = (await res.json()) as EnrichResponse;
      // Navigate on the server-canonical pair; leave `pending` set through the
      // route transition so the control stays disabled until the page unmounts.
      router.push(`/indicators/${data.type}/${encodeURIComponent(data.canonicalValue)}`);
    } catch {
      setError("Could not reach the enrichment service. Check your connection and try again.");
      setPending(false);
    }
  }

  const showUnrecognizedHint = trimmed !== "" && detected === null && error === null;

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-2" noValidate>
      <label htmlFor="enrich-q" className="text-sm font-medium text-text">
        Enrich an indicator
      </label>

      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          id="enrich-q"
          name="q"
          type="text"
          inputMode="text"
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          autoFocus
          disabled={pending}
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            if (error) setError(null);
          }}
          placeholder="8.8.8.8 · evil[.]com · hxxps://bad[.]host/x · CVE-2024-3094 · a1b2c3…"
          aria-invalid={error !== null}
          aria-describedby="enrich-feedback"
          className="flex-1 rounded-lg border border-rule bg-slab px-4 py-3 font-mono text-base text-text placeholder:text-muted/70 focus-visible:border-accent disabled:opacity-60"
        />
        <button
          type="submit"
          disabled={pending || detected === null}
          className="rounded-lg border border-accent bg-accent/10 px-5 py-3 text-sm font-medium text-accent transition-colors hover:bg-accent/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {pending ? "Enriching…" : "Enrich"}
        </button>
      </div>

      <div id="enrich-feedback" className="min-h-5 text-sm" aria-live="polite">
        {error !== null ? (
          <p role="alert" style={{ color: "var(--color-verdict-suspicious)" }}>
            {error}
          </p>
        ) : detected !== null ? (
          <p className="flex flex-wrap items-center gap-2 text-muted">
            <span
              className="rounded border px-1.5 py-0.5 text-xs uppercase tracking-wide"
              style={{ borderColor: "var(--color-accent)", color: "var(--color-accent)" }}
            >
              {TYPE_LABEL[detected.type]}
            </span>
            <span className="break-all font-mono text-xs text-muted">{detected.value}</span>
          </p>
        ) : showUnrecognizedHint ? (
          <p className="text-muted">No indicator type detected yet.</p>
        ) : (
          <p className="text-muted/70">Accepts {ACCEPTED_FORMS}.</p>
        )}
      </div>
    </form>
  );
}
