import { handlers } from "@/auth";

/**
 * Auth.js catch-all route. Runs on Node (default) so the Drizzle adapter and
 * database sessions in `auth.ts` are available — this route creates and reads
 * session rows, which the edge cannot.
 */
export const { GET, POST } = handlers;
