import { config } from "dotenv";

// Load env before any module that validates it (lib/env.ts) is imported.
config({ path: ".env.local" });

/**
 * Seed the fixed demo analyst row. The credentials demo provider returns this
 * user's hard-coded id without a database read, so the row must exist for demo
 * sign-in to create a session. Idempotent: safe to run repeatedly.
 *
 * Run with: pnpm db:seed
 */
async function main() {
  const { db } = await import("@/lib/db/client");
  const { users } = await import("@/lib/db/schema");
  const { DEMO_USER } = await import("@/lib/auth/demo");

  await db.unsafe
    .insert(users)
    .values({
      id: DEMO_USER.id,
      email: DEMO_USER.email,
      name: DEMO_USER.name,
      role: DEMO_USER.role,
    })
    .onConflictDoUpdate({
      target: users.id,
      set: { name: DEMO_USER.name, role: DEMO_USER.role },
    });

  console.log(`Seeded demo user ${DEMO_USER.email} (${DEMO_USER.id})`);
}

main().catch((error) => {
  console.error("Demo seed failed:", error);
  process.exitCode = 1;
});
