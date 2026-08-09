import type { DefaultSession } from "next-auth";
import type { Role } from "@/lib/auth/authorize";

/**
 * Module augmentation so `role` is part of the Auth.js types end to end: the
 * adapter user loaded from Postgres, the session exposed to the app, and the
 * JWT marker we set to force a database session for the credentials-based demo
 * provider (see auth.ts).
 */

declare module "next-auth" {
  interface User {
    role?: Role;
  }
  interface Session {
    user: {
      id: string;
      role: Role;
    } & DefaultSession["user"];
  }
}

declare module "@auth/core/adapters" {
  interface AdapterUser {
    role: Role;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    /** Set on the demo credentials sign-in so `jwt.encode` mints a DB session. */
    credentials?: boolean;
  }
}
