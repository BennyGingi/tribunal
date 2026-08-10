import { NextResponse, type NextRequest } from "next/server";
import authConfig from "@/auth.config";
import { authorizeRequest } from "@/lib/auth/authorize";
import { checkSignInRateLimit } from "@/lib/auth/rate-limit";

/**
 * Edge request proxy (Next 16 renamed `middleware.ts` → `proxy.ts`). Two jobs:
 *
 *  1. Rate-limit the auth sign-in POST before it reaches the handler.
 *  2. Optimistic route protection — redirect an unauthenticated request to a
 *     protected path to the sign-in page.
 *
 * Why "optimistic": sessions are stored in Postgres for revocability, and the
 * edge cannot reach Postgres, so this layer cannot resolve a session's role. It
 * only checks whether a session cookie is present. The authoritative role check
 * runs server-side in the protected route via `auth()` + `can(...)`. A stale or
 * revoked cookie may pass the edge here and is then rejected server-side.
 *
 * We import `authConfig` (adapter-free) rather than composing the full `auth.ts`
 * so no database/adapter code is pulled into the edge bundle.
 *
 * This layer also owns the Content-Security-Policy. A nonce-based CSP must be
 * generated per request, so it cannot live in `next.config.ts` (static headers).
 * See the header comment in `next.config.ts` for the full rationale.
 */

// Auth.js database-session cookie names, plaintext and __Secure- (production).
const SESSION_COOKIES = [
  "authjs.session-token",
  "__Secure-authjs.session-token",
];

/**
 * Top-level URL segments that belong to the authenticated (app) route group.
 * These render dynamically (see `app/(app)/layout.tsx`), so Next can stamp the
 * per-request nonce onto their scripts and they run under the strict CSP.
 * Everything else — `/`, `/signin`, the 404 fallback, `/api/*` — may be
 * statically prerendered and gets the static CSP instead (see `buildCsp`).
 */
const APP_ROUTE_PREFIXES = [
  "/dashboard",
  "/indicators",
  "/email",
  "/cases",
  "/detections",
  "/coverage",
  "/settings",
] as const;

function isAppRoute(pathname: string): boolean {
  return APP_ROUTE_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

/**
 * Build the Content-Security-Policy for one request.
 *
 * Three `script-src` modes:
 *
 *  - Production, (app) route: locked to the per-request nonce plus
 *    `'strict-dynamic'` — no `'unsafe-inline'`, no `'unsafe-eval'`. Next stamps
 *    its bootstrap script with this nonce (it reads it from the request CSP
 *    header set below) and `'strict-dynamic'` propagates that trust to the chunks
 *    it loads. This is the real XSS control and it covers the whole authenticated
 *    surface.
 *  - Production, non-(app) route: `'self' 'unsafe-inline'`. These paths can be
 *    statically prerendered (`/`, the 404 fallback), and a prerendered page has
 *    no request and therefore no nonce — its inline bootstrap scripts and its
 *    `'strict-dynamic'`-incompatible `<script src>` tags would be blocked by the
 *    strict policy. `'unsafe-inline'` lets those static scripts run. The trade is
 *    bounded: these routes carry no session and render no user-controlled data,
 *    so the strict policy earns nothing there. Narrowing `force-dynamic` to the
 *    (app) group is what lets them prerender at all.
 *  - Development (either): the dev server's HMR / React-Refresh runtime uses
 *    `eval` and injects unnonced inline scripts, so the strict policy would break
 *    it. Relax with `'unsafe-eval' 'unsafe-inline'` in development only.
 *
 * `style-src` keeps `'unsafe-inline'` in every mode — React inline style
 * attributes and Next's injected `<style>` blocks cannot carry a nonce
 * (documented in `next.config.ts`). Scripts, the XSS-relevant surface, stay
 * nonce-locked on the authenticated routes.
 */
function buildCsp(nonce: string, isDev: boolean, isApp: boolean): string {
  let scriptSrc: string;
  if (isDev) {
    scriptSrc = `'self' 'unsafe-eval' 'unsafe-inline'`;
  } else if (isApp) {
    scriptSrc = `'self' 'nonce-${nonce}' 'strict-dynamic'`;
  } else {
    scriptSrc = `'self' 'unsafe-inline'`;
  }

  return [
    `default-src 'self'`,
    `script-src ${scriptSrc}`,
    `style-src 'self' 'unsafe-inline'`,
    `img-src 'self' data:`,
    `font-src 'self' data:`,
    // Same-origin only. The SSE progress endpoint and API routes are first-party;
    // intel upstreams are called server-side, never from the browser.
    `connect-src 'self'`,
    `object-src 'none'`,
    `frame-src 'none'`,
    `frame-ancestors 'none'`,
    `base-uri 'self'`,
    `form-action 'self'`,
    // Upgrade in production only; in dev the app is served over http://localhost.
    ...(isDev ? [] : [`upgrade-insecure-requests`]),
  ].join("; ");
}

function clientIp(req: NextRequest): string {
  // Use the platform-normalized client IP (`x-real-ip`), which Vercel sets to
  // the actual TCP peer and overwrites on every request. We deliberately do NOT
  // key on the leftmost `x-forwarded-for` hop: a client can prepend arbitrary
  // entries to that header (Vercel appends the real IP *after* them), so the
  // first hop is attacker-controlled and would let a caller forge or rotate the
  // rate-limit key at will.
  return req.headers.get("x-real-ip") ?? "unknown";
}

/** True for the credentials/OAuth sign-in POST we want to throttle. */
function isSignInPost(req: NextRequest): boolean {
  return (
    req.method === "POST" &&
    (req.nextUrl.pathname.startsWith("/api/auth/callback/") ||
      req.nextUrl.pathname === "/api/auth/signin")
  );
}

export async function proxy(req: NextRequest): Promise<NextResponse> {
  // One nonce per request. `btoa` (not `Buffer`) because this runs on the edge
  // runtime, where Node's Buffer is unavailable.
  const nonce = btoa(crypto.randomUUID());
  const isDev = process.env.NODE_ENV !== "production";
  const isApp = isAppRoute(req.nextUrl.pathname);
  const csp = buildCsp(nonce, isDev, isApp);

  if (isSignInPost(req)) {
    const result = await checkSignInRateLimit(`signin:${clientIp(req)}`);
    if (!result.ok) {
      const res = new NextResponse("Too Many Requests", {
        status: 429,
        headers: { "Retry-After": String(Math.ceil((result.resetAt - Date.now()) / 1000)) },
      });
      res.headers.set("Content-Security-Policy", csp);
      return res;
    }
  }

  const hasSession = SESSION_COOKIES.some((name) => req.cookies.has(name));
  const decision = authorizeRequest({
    pathname: req.nextUrl.pathname,
    isAuthenticated: hasSession,
  });

  if (decision.type === "redirect") {
    const url = req.nextUrl.clone();
    url.pathname = authConfig.pages.signIn;
    url.search = "";
    url.searchParams.set("callbackUrl", req.nextUrl.pathname);
    const res = NextResponse.redirect(url);
    res.headers.set("Content-Security-Policy", csp);
    return res;
  }

  // For (app) routes, forward the nonce and CSP on the *request* so Next reads the
  // nonce and stamps its framework scripts with it. Non-(app) routes use the
  // static CSP (no nonce), so there is nothing to forward and nothing to stamp.
  const requestHeaders = new Headers(req.headers);
  if (isApp) {
    requestHeaders.set("x-nonce", nonce);
    requestHeaders.set("Content-Security-Policy", csp);
  }

  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

export default proxy;

/**
 * Run on app routes and the auth sign-in POST, but skip static assets and the
 * rest of the auth API (its callbacks set the cookies we check).
 */
export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico)$).*)",
  ],
};
