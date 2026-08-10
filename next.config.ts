import type { NextConfig } from "next";

/**
 * Security response headers.
 *
 * ─── Where the Content-Security-Policy lives ───────────────────────────────
 * The CSP is NOT set here. It is emitted per request by `proxy.ts` (the Next 16
 * middleware). This is deliberate and is the only correct pattern for a
 * nonce-based CSP in the App Router:
 *
 *   - A `next.config.ts` header is static — baked in at build time and identical
 *     for every response. A CSP nonce must be unique per response, so it cannot
 *     be expressed here without falling back to `'unsafe-inline'` for scripts,
 *     which defeats the point of having a CSP at all.
 *   - `proxy.ts` generates a fresh nonce per request, injects it into the
 *     request headers (Next reads it there and stamps its own framework/bootstrap
 *     scripts with `nonce="…"`), and sets the `Content-Security-Policy` response
 *     header with `script-src 'self' 'nonce-…' 'strict-dynamic'`. `strict-dynamic`
 *     lets those nonce-trusted scripts load the chunk graph without allowlisting
 *     every hashed filename.
 *   - In development the policy is relaxed (`'unsafe-eval'`/`'unsafe-inline'`)
 *     because the dev server's HMR/React-Refresh runtime evaluates injected code;
 *     the strict nonce policy applies only to production builds. See `proxy.ts`.
 *
 * Deliberate CSP loosenings (documented rather than silent, per project rules):
 *   - `style-src` includes `'unsafe-inline'`. React sets inline `style` attributes
 *     and Next/next-font inject `<style>` blocks; inline styles cannot carry a
 *     nonce, and there is no per-request hash for React's runtime style writes.
 *     This is the standard, accepted trade-off — the XSS-relevant surface is
 *     `script-src`, which stays nonce-locked with no `'unsafe-inline'`.
 *
 * Everything below is genuinely static and safe to bake in.
 */
const securityHeaders = [
  // Force HTTPS for two years including subdomains, and opt into the browser
  // preload list. Only meaningful over HTTPS; browsers ignore it on http/localhost.
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  // Never let a browser MIME-sniff a response into a different content type.
  { key: "X-Content-Type-Options", value: "nosniff" },
  // Send the full URL same-origin, only the origin cross-origin, nothing on downgrade.
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  // Static belt to the CSP's `frame-ancestors 'none'` (older engines honour this).
  { key: "X-Frame-Options", value: "DENY" },
  // Deny every powerful feature by default. This app needs none of them —
  // GeoIP is server-side, not browser geolocation.
  {
    key: "Permissions-Policy",
    value: [
      "accelerometer=()",
      "autoplay=()",
      "browsing-topics=()",
      "camera=()",
      "display-capture=()",
      "encrypted-media=()",
      "fullscreen=(self)",
      "geolocation=()",
      "gyroscope=()",
      "magnetometer=()",
      "microphone=()",
      "midi=()",
      "payment=()",
      "picture-in-picture=()",
      "publickey-credentials-get=()",
      "screen-wake-lock=()",
      "usb=()",
      "xr-spatial-tracking=()",
    ].join(", "),
  },
];

const nextConfig: NextConfig = {
  // Next 16 otherwise regenerates a CLAUDE.md on build, clobbering our
  // hand-written project conventions file. Keep our version authoritative.
  agentRules: false,
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
