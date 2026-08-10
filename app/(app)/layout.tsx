import type { ReactNode } from "react";
import Link from "next/link";
import { auth, signOut } from "@/auth";
import { Nav } from "./nav";

/**
 * Force dynamic rendering for the whole authenticated route group.
 *
 * The production Content-Security-Policy (see `proxy.ts`) locks `script-src` to
 * a per-request `'nonce-…' 'strict-dynamic'` with no `'unsafe-inline'`. Next can
 * only stamp that nonce onto its framework scripts while server-rendering a
 * request; a statically prerendered page has no request and therefore no nonce,
 * so its scripts would be blocked. Every (app) route already resolves a session
 * (`auth()` below), so it is dynamic in practice anyway — this makes the
 * guarantee explicit and scopes it here, off the public routes.
 */
export const dynamic = "force-dynamic";

/**
 * Application shell: persistent left navigation plus a header showing the
 * signed-in user, their role, and sign-out. When the viewer is the demo user, a
 * persistent banner makes the seeded-data tier explicit.
 *
 * Server component so it can resolve the session directly. The (auth) route
 * group deliberately sits outside this layout, so the sign-in page has no shell.
 */
export default async function AppLayout({ children }: { children: ReactNode }) {
  const session = await auth();
  const user = session?.user ?? null;
  const isDemo = user?.role === "demo";

  return (
    <div className="flex min-h-full flex-1">
      <aside className="flex w-56 shrink-0 flex-col border-r border-rule bg-ink">
        <div className="border-b border-rule px-4 py-4">
          <Link href="/dashboard" className="font-display text-xl font-semibold text-text">
            Tribunal
          </Link>
        </div>
        <Nav />
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-rule px-6 py-3">
          <div />
          <div className="flex items-center gap-4 text-sm">
            {user ? (
              <>
                <span className="text-muted">
                  {user.name ?? user.email}
                  <span className="ml-2 rounded border border-rule px-1.5 py-0.5 text-xs uppercase tracking-wide text-muted">
                    {user.role}
                  </span>
                </span>
                <form
                  action={async () => {
                    "use server";
                    await signOut({ redirectTo: "/signin" });
                  }}
                >
                  <button type="submit" className="text-accent hover:underline">
                    Sign out
                  </button>
                </form>
              </>
            ) : (
              <Link href="/signin" className="text-accent hover:underline">
                Sign in
              </Link>
            )}
          </div>
        </header>

        {isDemo ? (
          <div
            role="status"
            className="border-b border-rule bg-slab px-6 py-2 text-sm text-muted"
          >
            Demo mode — results come from a seeded dataset.
          </div>
        ) : null}

        <main className="min-w-0 flex-1 px-6 py-6">{children}</main>
      </div>
    </div>
  );
}
