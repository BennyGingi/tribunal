/**
 * The seeded demo analyst. A public portfolio app must let a recruiter in with
 * one click, so the "Explore as demo analyst" button signs in this fixed user
 * with no password.
 *
 * The id is a hard-coded UUID so the credentials provider can return it without
 * a database read (the provider's `authorize` must not touch Postgres — see
 * auth.config.ts). `scripts/seed-demo.ts` inserts this exact row; if it is
 * missing, demo sign-in fails loudly at session creation rather than silently
 * authenticating a non-existent user.
 */
export const DEMO_USER = {
  id: "00000000-0000-4000-a000-000000000001",
  email: "demo@tribunal.local",
  name: "Demo Analyst",
  role: "demo",
} as const;

/** Provider id for the one-click demo login. Referenced by proxy + UI. */
export const DEMO_PROVIDER_ID = "demo";
