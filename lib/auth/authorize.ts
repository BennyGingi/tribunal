/**
 * Authorization — the single place every access decision is made.
 *
 * Access model (BUILD-PLAN.md §4, open decision #2): "open fixtures, login for
 * live." Anonymous visitors and `demo` users may browse and run fixture-tier
 * lookups. Only `user` and `admin` may create live enrichment jobs or persist
 * BYOK keys.
 *
 * Every callsite in the app asks this module, and no callsite re-implements the
 * rule. If a new action or role appears, it is added here and nowhere else. The
 * exhaustive `switch` on `Action` makes "forgot to decide" a compile error.
 */

/** Roles as stored on `users.role`. Absence of a viewer means anonymous. */
export type Role = "demo" | "user" | "admin";

/** Who is asking. `null` is an unauthenticated (anonymous) visitor. */
export type Viewer = { role: Role } | null;

/**
 * The privileged actions we gate. Reads/browsing are intentionally not listed —
 * they are open to everyone and need no permission check.
 */
export type Action =
  | "browse" // view pages, fixture corpus
  | "run_fixture_lookup" // enrichment against the seeded fixture tier
  | "create_live_job" // enqueue a real upstream enrichment job
  | "persist_byok_key"; // store a bring-your-own-key credential

/** True when `demo` is enough. Live actions require a real account. */
function isLiveAccount(viewer: Viewer): boolean {
  return viewer?.role === "user" || viewer?.role === "admin";
}

/**
 * The authorization decision. Total over every (viewer, action) pair.
 */
export function can(viewer: Viewer, action: Action): boolean {
  switch (action) {
    case "browse":
    case "run_fixture_lookup":
      // Open tier: anonymous, demo, user, admin all allowed.
      return true;
    case "create_live_job":
    case "persist_byok_key":
      // Live tier: real accounts only.
      return isLiveAccount(viewer);
    default: {
      // Exhaustiveness guard: a new Action must extend this switch.
      const _never: never = action;
      return _never;
    }
  }
}

/**
 * Assert a viewer may perform an action, or throw. For server actions and route
 * handlers that have already resolved the viewer via `auth()`.
 */
export function assertCan(viewer: Viewer, action: Action): void {
  if (!can(viewer, action)) {
    throw new AuthorizationError(action);
  }
}

/** Thrown by `assertCan`. Carries the denied action, never the viewer. */
export class AuthorizationError extends Error {
  constructor(public readonly action: Action) {
    super(`Not authorized to perform: ${action}`);
    this.name = "AuthorizationError";
  }
}

// --- Edge route protection ----------------------------------------------------
//
// `proxy.ts` runs on the edge and cannot reach Postgres, so it cannot resolve a
// database session's role there. It performs an *optimistic* check: is this a
// protected path, and does the request carry a session cookie at all. The
// authoritative role check still happens server-side in the protected route via
// `auth()` + `can(...)`. This function holds the path policy so it is unit
// testable without a running server.

/** Path prefixes that require an authenticated session to view at all. */
export const PROTECTED_PREFIXES = ["/settings"] as const;

/** True when `pathname` falls under a protected prefix. */
export function isProtectedPath(pathname: string): boolean {
  return PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
}

export type RouteDecision = { type: "allow" } | { type: "redirect" };

/**
 * Decide whether a request to `pathname` may proceed given only whether it
 * carries a session cookie. Unauthenticated requests to a protected path are
 * redirected (to the sign-in page, resolved by the caller).
 */
export function authorizeRequest(input: {
  pathname: string;
  isAuthenticated: boolean;
}): RouteDecision {
  if (isProtectedPath(input.pathname) && !input.isAuthenticated) {
    return { type: "redirect" };
  }
  return { type: "allow" };
}
