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
 */

// Auth.js database-session cookie names, plaintext and __Secure- (production).
const SESSION_COOKIES = [
  "authjs.session-token",
  "__Secure-authjs.session-token",
];

function clientIp(req: NextRequest): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    return forwarded.split(",")[0]!.trim();
  }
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

export function proxy(req: NextRequest): NextResponse {
  if (isSignInPost(req)) {
    const result = checkSignInRateLimit(`signin:${clientIp(req)}`);
    if (!result.ok) {
      return new NextResponse("Too Many Requests", {
        status: 429,
        headers: { "Retry-After": String(Math.ceil((result.resetAt - Date.now()) / 1000)) },
      });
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
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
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
