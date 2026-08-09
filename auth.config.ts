import type { NextAuthConfig } from "next-auth";
import Credentials from "next-auth/providers/credentials";
import GitHub from "next-auth/providers/github";
import { DEMO_PROVIDER_ID, DEMO_USER } from "@/lib/auth/demo";

/**
 * Edge-safe Auth.js configuration: providers, pages, and callbacks with NO
 * adapter and NO database access. `proxy.ts` imports this on the edge runtime,
 * which cannot reach Postgres. The adapter and database-session wiring live in
 * `auth.ts`, which runs on Node.
 *
 * GitHub is the real provider; the demo provider is a password-less one-click
 * login for recruiters. Both must be resolvable without a DB query here — the
 * demo provider returns the hard-coded `DEMO_USER` (its row is seeded), never
 * looking it up.
 */

const providers: NextAuthConfig["providers"] = [
  // A GitHub OAuth app is optional in local dev; include the provider only when
  // credentials are configured so demo-login-only development still works.
  ...(process.env.AUTH_GITHUB_ID && process.env.AUTH_GITHUB_SECRET
    ? [GitHub]
    : []),
  Credentials({
    id: DEMO_PROVIDER_ID,
    name: "Demo analyst",
    // No fields: the demo login takes no input. The button simply POSTs.
    credentials: {},
    authorize() {
      // No secret to check — this is an intentionally open demo identity. We
      // return the fixed demo user without touching the database (forbidden in
      // this edge-imported module). Its row must exist; scripts/seed-demo.ts
      // guarantees that.
      return {
        id: DEMO_USER.id,
        email: DEMO_USER.email,
        name: DEMO_USER.name,
        role: DEMO_USER.role,
      };
    },
  }),
];

export const authConfig = {
  providers,
  pages: {
    signIn: "/signin",
  },
  callbacks: {
    /**
     * Mark the demo credentials sign-in so `auth.ts`'s `jwt.encode` override
     * mints a real database session for it (Credentials would otherwise force a
     * JWT session, defeating server-side revocability). Runs on Node during the
     * sign-in POST, not on the edge.
     */
    jwt({ token, account }) {
      if (account?.provider === DEMO_PROVIDER_ID) {
        token.credentials = true;
      }
      return token;
    },
    /**
     * Expose id and role on the session. With database sessions, `user` is the
     * Postgres row loaded by the adapter, so `role` is authoritative here — the
     * app authorizes on this, never on client-supplied data.
     */
    session({ session, user }) {
      if (session.user) {
        session.user.id = user.id;
        // With database sessions `user` is the adapter row (role always set);
        // default to least privilege if a provider ever omits it.
        session.user.role = user.role ?? "demo";
      }
      return session;
    },
  },
} satisfies NextAuthConfig;

export default authConfig;
