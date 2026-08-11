/**
 * Indicator parser — the single front door for all user-supplied indicators
 * (pasted into the enrichment hub, extracted from phishing emails). It detects
 * the indicator type, refangs any defanged form, and canonicalizes the value so
 * that `(type, canonical_value)` is stable and deduplicatable downstream.
 *
 * Design decisions worth knowing:
 *  - Pure and isomorphic. No Node-only APIs: IP and IDNA handling go through the
 *    WHATWG `URL` (available in both the browser input box and the server), so
 *    this module can run on either side. `URL` gives us punycode/IDNA host
 *    normalization and RFC 5952 IPv6 compression for free, and rejects invalid
 *    hosts for us.
 *  - Strict by construction. This is untrusted input; every validator rejects
 *    near-misses (a 31-char hex string, `999.1.1.1`, a numeric TLD) rather than
 *    guessing. Anything unrecognized is surfaced, never silently coerced.
 *  - Defanging a URL brackets only the host's dots, matching SOC reporting
 *    convention: the host is the dangerous, clickable part; path/query dots are
 *    left literal. That is what makes the refang round-trip clean even when the
 *    path itself contains dots.
 */

// IndicatorType and HashKind are defined once in ./types (the intel contract).
// Re-exported here so existing importers of the parser are unaffected.
import type { HashKind, IndicatorType } from "./types";
export type { HashKind, IndicatorType };

export interface ParsedIndicator {
  type: IndicatorType;
  /** Canonical value — lowercased hashes, IDNA host, compressed IPv6, etc. */
  value: string;
  /** The token as it was after refang/unwrap, before canonicalization. */
  original: string;
  /** Present only for `hash`. */
  hashKind?: HashKind;
}

export interface ParseResult {
  indicators: ParsedIndicator[];
  unrecognized: string[];
}

// A hostname in its ASCII/punycode form: labels of alnum+hyphen (no leading or
// trailing hyphen), at least two labels, and a TLD that is alphabetic or a
// punycode `xn--` label. The alpha-TLD rule is what rejects a failed IPv4 like
// `999.1.1.1` (numeric TLD) from ever being classified as a domain.
const DOMAIN_RE =
  /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{2,59}|[a-z]{2,63})$/;

const HASH_LENGTHS: Record<number, HashKind> = { 32: "md5", 40: "sha1", 64: "sha256" };

// --- refang / defang --------------------------------------------------------

/**
 * Reverse defanging. Tolerant of mixed and partial forms: `hxxp`/`hXXp`,
 * bracketed/parenthesized/braced dots and ats in both symbol (`[.]`, `{@}`) and
 * word (`[dot]`, `(at)`) spellings, and bracketed scheme punctuation.
 */
export function refang(value: string): string {
  let s = value;
  s = s.replace(/hxxp(s?)/gi, "http$1");
  s = s.replace(/\[:\/\/\]/g, "://");
  s = s.replace(/[[({]\s*:\s*[\])}]/g, ":");
  s = s.replace(/[[({]\s*(?:\.|dot)\s*[\])}]/gi, ".");
  s = s.replace(/[[({]\s*(?:@|at)\s*[\])}]/gi, "@");
  return s;
}

/**
 * Defang a canonical value for display/reporting. `http/https` become
 * `hxxp/hxxps`, dots become `[.]`, and (for emails) `@` becomes `[@]`. For
 * URLs, only the host's dots are bracketed — path and query dots stay literal.
 */
export function defang(value: string, type: IndicatorType): string {
  switch (type) {
    case "url": {
      let u: URL;
      try {
        u = new URL(value);
      } catch {
        return value.replaceAll(".", "[.]");
      }
      const scheme =
        u.protocol === "https:" ? "hxxps" : u.protocol === "http:" ? "hxxp" : u.protocol.slice(0, -1);
      const host = u.hostname.replaceAll(".", "[.]");
      const auth = u.username ? `${u.username}${u.password ? `:${u.password}` : ""}@` : "";
      const port = u.port ? `:${u.port}` : "";
      return `${scheme}://${auth}${host}${port}${u.pathname}${u.search}${u.hash}`;
    }
    case "email":
      return value.replaceAll(".", "[.]").replace("@", "[@]");
    case "domain":
    case "ip":
      return value.replaceAll(".", "[.]");
    case "hash":
    case "cve":
      return value;
  }
}

// --- validators / canonicalizers --------------------------------------------

/** Canonical dotted-quad, or null. Rejects out-of-range and octal-ish octets. */
function canonicalIpv4(s: string): string | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const parts = [m[1], m[2], m[3], m[4]];
  for (const p of parts) {
    if (p === undefined) return null;
    if (p.length > 1 && p.startsWith("0")) return null; // reject 01, 010 (octal ambiguity)
    if (Number(p) > 255) return null;
  }
  return parts.join(".");
}

/** Compressed (RFC 5952) IPv6 via the URL parser, or null if not valid IPv6. */
function canonicalIpv6(s: string): string | null {
  try {
    const u = new URL(`http://[${s}]`);
    if (u.pathname !== "/" || u.port !== "" || u.search !== "") return null;
    const h = u.hostname;
    if (!h.startsWith("[") || !h.endsWith("]")) return null;
    return h.slice(1, -1);
  } catch {
    return null;
  }
}

/** Return the ASCII/punycode hostname for a bare host token, or null. */
function asciiHost(host: string): string | null {
  // A bare host carries no authority/path punctuation. Reject it here so a
  // token like `@example.com` is not silently reduced to its host component.
  if (/[@/\\?#]/.test(host)) return null;
  try {
    const u = new URL(`http://${host}`);
    // Reject anything that was not purely a host (a stray path, port, auth, …).
    if (u.pathname !== "/" || u.search !== "" || u.username !== "" || u.password !== "" || u.port !== "")
      return null;
    return u.hostname;
  } catch {
    return null;
  }
}

function isValidUrlHost(hostname: string): boolean {
  // The URL parser already validated and bracketed any IPv6 literal.
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  if (canonicalIpv4(hostname) !== null) return true;
  return DOMAIN_RE.test(hostname);
}

function canonicalUrl(raw: string, original: string): ParsedIndicator | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  if (!isValidUrlHost(u.hostname)) return null;
  u.hash = ""; // strip fragment; scheme+host are already lowercased, path case kept, query kept
  return { type: "url", value: u.toString(), original };
}

function parseEmail(s: string, original: string): ParsedIndicator | null {
  const at = s.lastIndexOf("@");
  if (at <= 0 || at === s.length - 1) return null;
  const local = s.slice(0, at);
  const domain = s.slice(at + 1);
  if (!/^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$/.test(local)) return null;
  if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) return null;
  const host = asciiHost(domain.replace(/\.$/, ""));
  if (host === null || !DOMAIN_RE.test(host)) return null;
  return { type: "email", value: `${local}@${host}`, original };
}

// --- unwrapping -------------------------------------------------------------

/** Strip symmetric wrappers people paste around indicators: <a@b>, "x", (y). */
function stripWrappers(input: string): string {
  let s = input;
  let prev: string;
  do {
    prev = s;
    if (s.startsWith("<") && s.endsWith(">")) s = s.slice(1, -1);
    else if (s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
    else if (s.startsWith("'") && s.endsWith("'")) s = s.slice(1, -1);
    else if (s.startsWith("(") && s.endsWith(")")) s = s.slice(1, -1);
    s = s.trim();
  } while (s !== prev);
  return s;
}

// --- public parse -----------------------------------------------------------

/** Detect, refang, and canonicalize a single indicator. Null if unrecognized. */
export function parseIndicator(input: string): ParsedIndicator | null {
  let s = stripWrappers(input.trim());
  s = refang(s).trim();
  if (s === "") return null;

  // CVE — unambiguous, highest priority.
  if (/^cve-\d{4}-\d{4,}$/i.test(s)) {
    return { type: "cve", value: s.toUpperCase(), original: s };
  }

  // Explicit scheme → URL (http/https only; other schemes are not indicators).
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(s);
  if (scheme) {
    const proto = scheme[1]?.toLowerCase();
    if (proto === "http" || proto === "https") return canonicalUrl(s, s);
    return null;
  }

  // Email — has `@`, no path. (`user@host/path` is a URL with userinfo, below.)
  if (s.includes("@") && !s.includes("/")) {
    const email = parseEmail(s, s);
    if (email) return email;
  }

  // IP literal.
  const v4 = canonicalIpv4(s);
  if (v4) return { type: "ip", value: v4, original: s };
  if (s.includes(":")) {
    const v6 = canonicalIpv6(s);
    if (v6) return { type: "ip", value: v6, original: s };
  }

  // Hash — a bare hex string of a known digest length.
  if (/^[0-9a-f]+$/i.test(s)) {
    const kind = HASH_LENGTHS[s.length];
    if (kind) return { type: "hash", value: s.toLowerCase(), original: s, hashKind: kind };
  }

  // Scheme-less URL — a path or query distinguishes it from a bare domain.
  if (s.includes("/") || s.includes("?")) {
    const url = canonicalUrl(`http://${s}`, s);
    if (url) return url;
  }

  // Bare domain.
  const host = asciiHost(s.replace(/\.$/, ""));
  if (host !== null && DOMAIN_RE.test(host)) {
    return { type: "domain", value: host, original: s };
  }

  return null;
}

/**
 * Parse a bulk paste. Splits on whitespace, commas, and semicolons, dedupes by
 * canonical value, and returns the parsed indicators plus the tokens that did
 * not resolve to any type.
 */
export function parseIndicators(input: string): ParseResult {
  const indicators: ParsedIndicator[] = [];
  const unrecognized: string[] = [];
  const seen = new Set<string>();
  const seenUnknown = new Set<string>();

  for (const token of input.split(/[\s,;]+/)) {
    if (token === "") continue;
    const parsed = parseIndicator(token);
    if (parsed) {
      const key = `${parsed.type} ${parsed.value}`;
      if (!seen.has(key)) {
        seen.add(key);
        indicators.push(parsed);
      }
    } else if (!seenUnknown.has(token)) {
      seenUnknown.add(token);
      unrecognized.push(token);
    }
  }

  return { indicators, unrecognized };
}
