import http from "node:http";
import https from "node:https";
import net from "node:net";
import { lookup as dnsLookup } from "node:dns/promises";

/**
 * SSRF-hardened HTTP client. Every outbound request in the application goes
 * through here (CLAUDE.md). It fetches URLs and resolves domains that originate
 * from untrusted user input — pasted indicators, URLs pulled out of phishing
 * emails. The threat model is an attacker trying to make our server reach
 * internal network resources or cloud metadata, or to exhaust our resources.
 *
 * Controls:
 *  - http/https schemes only.
 *  - Resolve the host up front and reject if ANY resolved address is internal.
 *  - Reject internal IP literals in every notation (the WHATWG URL parser
 *    normalizes decimal/octal/hex/shorthand IPv4 to dotted-quad for us, and we
 *    validate that).
 *  - Follow redirects manually, re-validating every hop (max 3).
 *  - Pin the validated IP for the actual connection (custom DNS lookup) so a
 *    second, attacker-controlled resolution cannot swap in an internal address
 *    after the check — DNS rebinding defense. This is why we cannot use the
 *    platform fetch/undici, which offers no per-request lookup hook.
 *  - Hard timeout via AbortSignal, response size cap enforced while streaming.
 *
 * Thrown errors never include a response body.
 */

export type SafeFetchReason =
  | "invalid_url"
  | "blocked_scheme"
  | "blocked_address"
  | "dns_error"
  | "too_many_redirects"
  | "redirect_without_location"
  | "response_too_large"
  | "timeout"
  | "aborted"
  | "request_failed";

export class SafeFetchError extends Error {
  readonly reason: SafeFetchReason;
  constructor(reason: SafeFetchReason, message: string) {
    super(message);
    this.name = "SafeFetchError";
    this.reason = reason;
  }
}

export interface SafeFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  /** Overrides the default User-Agent. */
  userAgent?: string;
  /** Hard timeout in milliseconds. Default 10000. */
  timeoutMs?: number;
  /** Maximum redirects to follow. Default 3. */
  maxRedirects?: number;
  /** Maximum response body size in bytes. Default 5 MiB. */
  maxBytes?: number;
  /** Caller abort signal, combined with the internal timeout. */
  signal?: AbortSignal;
}

/** A resolved DNS address. */
export interface ResolvedAddress {
  address: string;
  family: number;
}

/** Injectable DNS resolver. Returns every address a host resolves to. */
export type DnsResolver = (hostname: string) => Promise<ResolvedAddress[]>;

/** What the transport is asked to do: connect to a pinned IP and stream back. */
export interface TransportRequest {
  url: string;
  pinnedIp: string;
  family: number;
  method: string;
  headers: Record<string, string>;
  body?: string | Uint8Array;
  signal: AbortSignal;
}

/** Minimal response shape the transport yields. */
export interface TransportResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: AsyncIterable<Uint8Array>;
}

/** Injectable transport. The default pins the IP via a custom socket lookup. */
export type Transport = (request: TransportRequest) => Promise<TransportResponse>;

const DEFAULT_USER_AGENT = "tribunal-safefetch/0.1";
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_REDIRECTS = 3;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// Headers that must never cross an origin boundary on redirect. Intel adapters
// pass API keys as request headers, so an upstream redirect to an
// attacker-controlled host would otherwise exfiltrate our credentials.
const SENSITIVE_HEADER_EXACT = new Set(["authorization", "cookie"]);
const SENSITIVE_HEADER_PATTERN = /api[-_]?key|x-apikey|x-auth|token/i;

function isSensitiveHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return SENSITIVE_HEADER_EXACT.has(lower) || SENSITIVE_HEADER_PATTERN.test(lower);
}

function stripSensitiveHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!isSensitiveHeader(name)) out[name] = value;
  }
  return out;
}

// --- IP range classification -------------------------------------------------

/**
 * True if an IPv4 address is one we must never connect to: private, loopback,
 * link-local (incl. the 169.254.169.254 cloud metadata endpoint), CGNAT, the
 * 0.0.0.0/8 "this host" block, plus multicast/reserved as extra hardening.
 */
function isBlockedIpv4(a: number, b: number, c: number, d: number): boolean {
  void c;
  void d;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local + metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // 224/4 multicast + 240/4 reserved + 255.255.255.255
  return false;
}

function parseIpv4(input: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(input);
  if (!match) return null;
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return [a, b, c, d];
}

/** Expand any valid IPv6 string (incl. embedded IPv4) to 16 bytes. */
function parseIpv6ToBytes(input: string): number[] | null {
  let s = input.toLowerCase();

  // Zone id (fe80::1%eth0) — strip it, it does not affect classification.
  const percent = s.indexOf("%");
  if (percent !== -1) s = s.slice(0, percent);

  // Embedded IPv4 tail: ::ffff:127.0.0.1 or ::127.0.0.1
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon === -1) return null;
    const v4 = parseIpv4(s.slice(lastColon + 1));
    if (!v4) return null;
    const [a, b, c, d] = v4;
    const hextets = `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
    s = s.slice(0, lastColon + 1) + hextets;
  }

  const halves = s.split("::");
  if (halves.length > 2) return null;

  const head = halves[0] ? halves[0].split(":").filter((x) => x !== "") : [];
  const hasCompression = halves.length === 2;
  const tail = hasCompression && halves[1] ? halves[1].split(":").filter((x) => x !== "") : [];

  let groups: string[];
  if (hasCompression) {
    const missing = 8 - (head.length + tail.length);
    if (missing < 0) return null;
    groups = [...head, ...Array<string>(missing).fill("0"), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }

  const bytes: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    const value = parseInt(g, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes.length === 16 ? bytes : null;
}

function isBlockedIpv6Bytes(b: number[]): boolean {
  const at = (i: number): number => b[i] ?? 0;
  const zeros = (start: number, end: number): boolean => {
    for (let i = start; i < end; i++) if (at(i) !== 0) return false;
    return true;
  };

  if (zeros(0, 16)) return true; // :: unspecified
  if (zeros(0, 15) && at(15) === 1) return true; // ::1 loopback
  if ((at(0) & 0xfe) === 0xfc) return true; // fc00::/7 unique local
  if (at(0) === 0xfe && (at(1) & 0xc0) === 0x80) return true; // fe80::/10 link-local

  // IPv4-mapped ::ffff:0:0/96 — validate the embedded IPv4.
  if (zeros(0, 10) && at(10) === 0xff && at(11) === 0xff) {
    return isBlockedIpv4(at(12), at(13), at(14), at(15));
  }
  // IPv4-compatible ::/96 (deprecated) — treat the same way.
  if (zeros(0, 12)) {
    return isBlockedIpv4(at(12), at(13), at(14), at(15));
  }
  return false;
}

/** Classify a bare IP string (no brackets). Unparseable input is blocked. */
export function isBlockedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) {
    const v4 = parseIpv4(ip);
    return v4 ? isBlockedIpv4(v4[0], v4[1], v4[2], v4[3]) : true;
  }
  if (family === 6) {
    const bytes = parseIpv6ToBytes(ip);
    return bytes ? isBlockedIpv6Bytes(bytes) : true;
  }
  return true;
}

// --- Default transport (pins the validated IP) -------------------------------

const defaultResolver: DnsResolver = async (hostname) => {
  const results = await dnsLookup(hostname, { all: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

const defaultTransport: Transport = (req) =>
  new Promise<TransportResponse>((resolve, reject) => {
    const target = new URL(req.url);
    const isHttps = target.protocol === "https:";
    const mod = isHttps ? https : http;

    // Custom lookup: connect to the exact IP we validated. Never re-resolve —
    // this is the DNS-rebinding pin.
    const lookup: net.LookupFunction = (_hostname, _opts, cb) => {
      cb(null, req.pinnedIp, req.family);
    };

    const bareHost = target.hostname.replace(/^\[|\]$/g, "");
    const isLiteral = net.isIP(bareHost) !== 0;

    const clientReq = mod.request(
      target,
      {
        method: req.method,
        headers: req.headers,
        signal: req.signal,
        lookup,
        // Preserve SNI + cert validation against the domain while the socket
        // goes to the pinned IP. Omit for IP-literal hosts.
        ...(isHttps && !isLiteral ? { servername: bareHost } : {}),
      },
      (res) => {
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: res,
        });
      },
    );

    clientReq.on("error", reject);
    if (req.body !== undefined) clientReq.write(req.body);
    clientReq.end();
  });

// --- Core -------------------------------------------------------------------

function headerValue(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

function toHeaders(headers: Record<string, string | string[] | undefined>): Headers {
  const out = new Headers();
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) for (const item of value) out.append(key, item);
    else out.set(key, value);
  }
  return out;
}

/** Signal cancellation to a stream we are abandoning (e.g. a redirect body). */
async function discard(body: AsyncIterable<Uint8Array>): Promise<void> {
  const iterator = body[Symbol.asyncIterator]();
  try {
    await iterator.return?.(undefined);
  } catch {
    // Best-effort cleanup; nothing actionable.
  }
}

/** Read a body into memory, throwing before the cap is exceeded. */
async function readCapped(
  body: AsyncIterable<Uint8Array>,
  maxBytes: number,
  signal: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of body) {
    if (signal.aborted) throw new SafeFetchError("aborted", "Request aborted");
    total += chunk.length;
    if (total > maxBytes) {
      await discard(body);
      throw new SafeFetchError("response_too_large", "Response exceeded the size cap");
    }
    chunks.push(chunk);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/** Validate scheme + host and return the IP to pin for this URL. */
async function validateAndPin(
  target: URL,
  resolve: DnsResolver,
): Promise<{ address: string; family: number }> {
  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new SafeFetchError("blocked_scheme", `Scheme not allowed: ${target.protocol}`);
  }

  const bareHost = target.hostname.replace(/^\[|\]$/g, "");
  if (bareHost === "") throw new SafeFetchError("invalid_url", "Missing host");

  const literalFamily = net.isIP(bareHost);
  if (literalFamily !== 0) {
    if (isBlockedIp(bareHost)) {
      throw new SafeFetchError("blocked_address", "Host resolves to a blocked address");
    }
    return { address: bareHost, family: literalFamily };
  }

  let addresses: ResolvedAddress[];
  try {
    addresses = await resolve(bareHost);
  } catch {
    throw new SafeFetchError("dns_error", "DNS resolution failed");
  }
  if (addresses.length === 0) {
    throw new SafeFetchError("dns_error", "Host did not resolve");
  }
  // Reject if ANY resolved address is internal — a mixed public/private result
  // is still an SSRF vector.
  for (const addr of addresses) {
    if (isBlockedIp(addr.address)) {
      throw new SafeFetchError("blocked_address", "Host resolves to a blocked address");
    }
  }
  const first = addresses[0];
  if (!first) throw new SafeFetchError("dns_error", "Host did not resolve");
  return { address: first.address, family: first.family };
}

export interface SafeFetchDeps {
  resolve?: DnsResolver;
  transport?: Transport;
}

export function createSafeFetch(deps: SafeFetchDeps = {}) {
  const resolve = deps.resolve ?? defaultResolver;
  const transport = deps.transport ?? defaultTransport;

  return async function safeFetch(url: string, options: SafeFetchOptions = {}): Promise<Response> {
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
    const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;

    let target: URL;
    try {
      target = new URL(url);
    } catch {
      throw new SafeFetchError("invalid_url", "Malformed URL");
    }

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    if (options.signal) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener("abort", () => controller.abort(), { once: true });
    }

    let method = options.method ?? "GET";
    let body = options.body;
    let headers: Record<string, string> = { "user-agent": userAgent, ...options.headers };

    try {
      for (let redirects = 0; ;) {
        const pinned = await validateAndPin(target, resolve);

        const res = await transport({
          url: target.toString(),
          pinnedIp: pinned.address,
          family: pinned.family,
          method,
          headers,
          body,
          signal: controller.signal,
        });

        if (REDIRECT_STATUSES.has(res.status)) {
          const location = headerValue(res.headers, "location");
          await discard(res.body);
          if (!location) {
            throw new SafeFetchError("redirect_without_location", "Redirect without Location");
          }
          if (redirects >= maxRedirects) {
            throw new SafeFetchError("too_many_redirects", "Too many redirects");
          }
          redirects += 1;

          const next = new URL(location, target);
          // Strip credential-bearing headers when the redirect leaves the
          // current origin, so an attacker-controlled hop cannot capture keys.
          if (next.origin !== target.origin) {
            headers = stripSensitiveHeaders(headers);
          }
          // Drop the body and switch to GET on the method-changing redirects.
          if (
            res.status === 303 ||
            ((res.status === 301 || res.status === 302) && method !== "GET" && method !== "HEAD")
          ) {
            method = "GET";
            body = undefined;
          }
          target = next;
          continue;
        }

        const bytes = await readCapped(res.body, maxBytes, controller.signal);
        return new Response(bytes, { status: res.status, headers: toHeaders(res.headers) });
      }
    } catch (error) {
      if (error instanceof SafeFetchError) throw error;
      if (controller.signal.aborted) {
        throw timedOut
          ? new SafeFetchError("timeout", "Request timed out")
          : new SafeFetchError("aborted", "Request aborted");
      }
      // Never surface an upstream error's payload — only a generic reason.
      throw new SafeFetchError("request_failed", "Upstream request failed");
    } finally {
      clearTimeout(timer);
    }
  };
}

/** The application-wide SSRF-guarded fetch. */
export const safeFetch = createSafeFetch();
