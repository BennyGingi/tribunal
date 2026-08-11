/**
 * The intel source registry. Registration is a single array: adding a source
 * means implementing the adapter in `lib/intel/sources/<id>.ts` and appending
 * it here. Nothing else in the codebase enumerates sources.
 *
 * The lookup helpers are split into pure functions over an explicit `sources`
 * argument (testable without touching the live registry) and thin bindings to
 * `SOURCES` for callers.
 */

import { abuseipdb } from "./sources/abuseipdb";
import { greynoise } from "./sources/greynoise";
import { virustotal } from "./sources/virustotal";
import type { IndicatorType, IntelSource } from "./types";

/**
 * Every registered source. Adding a source is one line here plus its adapter
 * file. Order is the default fan-out order for the worker.
 */
export const SOURCES: IntelSource[] = [virustotal, abuseipdb, greynoise];

/** Sources from `list` that support `type`. Pure; the binding below uses `SOURCES`. */
export function sourcesForType(list: IntelSource[], type: IndicatorType): IntelSource[] {
  return list.filter((s) => s.supports.includes(type));
}

/** Look up a source in `list` by id. Pure. */
export function sourceByIdIn(list: IntelSource[], id: string): IntelSource | undefined {
  return list.find((s) => s.id === id);
}

/** All registered sources. */
export function allSources(): IntelSource[] {
  return SOURCES;
}

/** Registered sources supporting the given indicator type. */
export function sourcesSupporting(type: IndicatorType): IntelSource[] {
  return sourcesForType(SOURCES, type);
}

/** A registered source by id, or `undefined`. */
export function sourceById(id: string): IntelSource | undefined {
  return sourceByIdIn(SOURCES, id);
}
