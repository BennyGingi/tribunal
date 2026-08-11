import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { asIndicatorType, loadIndicatorDetail } from "@/lib/intel/detail";
import { parseIndicator } from "@/lib/intel/parse";
import { IndicatorDetail } from "./indicator-detail";

/**
 * Indicator detail route. The path carries `(type, value)`; both are untrusted.
 * The type is narrowed to the indicator taxonomy and the value is run back
 * through the parser so the URL canonicalizes to the same `(type, canonical)`
 * key the enrichment pipeline stored under — a link, a hand-typed URL, and a
 * defanged paste all resolve to one page. Anything that fails to parse, or whose
 * parsed type disagrees with the path, is a 404 rather than an invented lookup.
 *
 * No auth gate: reads are public (anonymous viewers see the fixture tier); the
 * loader itself queries the shared indicator tables, never user-owned rows.
 */

interface RouteParams {
  params: Promise<{ type: string; value: string }>;
}

/** Narrow the path params to a canonical `(type, value)` pair, or null. */
async function resolveParams(params: RouteParams["params"]) {
  const { type: rawType, value: rawValue } = await params;
  const type = asIndicatorType(rawType);
  if (!type) return null;

  const parsed = parseIndicator(decodeURIComponent(rawValue));
  if (!parsed || parsed.type !== type) return null;

  return { type, canonicalValue: parsed.value };
}

export async function generateMetadata({ params }: RouteParams): Promise<Metadata> {
  const resolved = await resolveParams(params);
  if (!resolved) return { title: "Indicator not found" };
  return { title: `${resolved.canonicalValue} · Indicator` };
}

export default async function IndicatorDetailPage({ params }: RouteParams) {
  const resolved = await resolveParams(params);
  if (!resolved) notFound();

  const detail = await loadIndicatorDetail(resolved.type, resolved.canonicalValue);
  if (!detail) notFound();

  return (
    <IndicatorDetail
      indicatorId={detail.indicatorId}
      type={detail.type}
      canonicalValue={detail.canonicalValue}
      sources={detail.sources}
      known={detail.known}
      pending={detail.pending}
      initialVerdict={detail.verdict}
    />
  );
}
