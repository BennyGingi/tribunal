import { DrizzleAdapter } from "@auth/drizzle-adapter";
import NextAuth from "next-auth";
import { encode as defaultEncode } from "next-auth/jwt";
import { authConfig } from "@/auth.config";
import { db } from "@/lib/db/client";
import { accounts, sessions, users, verificationTokens } from "@/lib/db/schema";

/**
 * Node-runtime Auth.js composition: the edge-safe `authConfig` plus the Drizzle
 * adapter and database sessions. Exports the handlers, `auth`, `signIn`, and
 * `signOut` used by the route handler, server components, and server actions.
 *
 * Database sessions are chosen for revocability: a session lives as a row we can
 * delete. OAuth (GitHub) gets this for free. The demo login uses the Credentials
 * provider, which Auth.js would normally pin to a JWT session — so we bridge it
 * to a database session below.
 */

/** 30 days, matching Auth.js's default session lifetime. */
const SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;

const adapter = DrizzleAdapter(db.unsafe, {
  usersTable: users,
  accountsTable: accounts,
  sessionsTable: sessions,
  verificationTokensTable: verificationTokens,
});

export const { handlers, auth, signIn, signOut } = NextAuth({
  ...authConfig,
  adapter,
  // Trust the host header. On Vercel this is inferred automatically; setting it
  // explicitly keeps self-hosted and local production runs working. Safe here
  // because the deployment platform terminates and fixes the Host header.
  trustHost: true,
  // Database sessions (for revocability) come from the adapter's default
  // strategy. We deliberately do NOT set `strategy: "database"` explicitly:
  // Auth.js rejects an explicit database strategy when the only provider is
  // credentials (our demo login before GitHub is configured). With the strategy
  // left implicit the adapter still selects database sessions, and the
  // `jwt.encode` override below mints the session row for the credentials path.
  session: { maxAge: SESSION_MAX_AGE_SECONDS },
  jwt: {
    /**
     * Bridge the demo Credentials sign-in to a *database* session. `authConfig`
     * flags the token with `credentials: true` in its `jwt` callback; here we
     * mint a session row via the adapter and return its opaque token as the
     * cookie value instead of a signed JWT. Every other sign-in (GitHub) falls
     * through to the default JWT encoder, which the database strategy uses only
     * as a transport for the session token.
     */
    async encode(params) {
      if (params.token?.credentials) {
        const userId = params.token.sub;
        if (!userId) {
          throw new Error("Cannot create a demo session without a user id");
        }
        if (!adapter.createSession) {
          throw new Error("Adapter does not support database sessions");
        }
        const sessionToken = crypto.randomUUID();
        await adapter.createSession({
          sessionToken,
          userId,
          expires: new Date(Date.now() + SESSION_MAX_AGE_SECONDS * 1000),
        });
        return sessionToken;
      }
      return defaultEncode(params);
    },
  },
});
