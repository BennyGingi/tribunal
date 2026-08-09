import { pgTable, text, uuid } from "drizzle-orm/pg-core";
import { beforeAll, describe, expect, it, vi } from "vitest";
// Type-only import: erased at runtime, so it does not trigger lib/env's
// boot-time validation. Runtime values come from the dynamic import below.
import type { UserOwnedBrand } from "./client";

// A throwaway user-owned table. It exists only for these tests — real
// owner-scoped tables arrive in Phase 1.
const fixture = pgTable("scope_fixture", {
  id: uuid("id").primaryKey().defaultRandom(),
  ownerId: uuid("owner_id").notNull(),
  value: text("value"),
});

// Same table typed as branded / unbranded for the compile-time gate checks.
const ownedFixture = fixture as typeof fixture & UserOwnedBrand;
const plainFixture = fixture;

let db: typeof import("./client").db;
let userOwned: typeof import("./client").userOwned;

beforeAll(async () => {
  // Stub a valid env so importing the client (which imports lib/env) succeeds.
  // The localhost URL is never connected to — we only build SQL, not run it.
  vi.stubEnv("DATABASE_URL", "postgresql://user:pass@localhost:5432/tribunal");
  vi.stubEnv("AUTH_SECRET", "x".repeat(32));
  const mod = await import("./client");
  db = mod.db;
  userOwned = mod.userOwned;
});

describe("db.forUser scoping", () => {
  it("scopes a select to the user's rows", () => {
    const { sql, params } = db.forUser("user-1").select(ownedFixture).toSQL();
    expect(sql).toMatch(/owner_id/);
    expect(params).toContain("user-1");
  });

  it("injects owner_id on insert", () => {
    const { params } = db.forUser("user-2").insert(ownedFixture, { value: "hello" }).toSQL();
    expect(params).toContain("user-2");
    expect(params).toContain("hello");
  });

  it("scopes a delete to the user's rows", () => {
    const { sql, params } = db.forUser("user-3").delete(ownedFixture).toSQL();
    expect(sql).toMatch(/owner_id/);
    expect(params).toContain("user-3");
  });

  it("uses the given user id, not a shared one", () => {
    const a = db.forUser("alice").select(ownedFixture).toSQL();
    const b = db.forUser("bob").select(ownedFixture).toSQL();
    expect(a.params).toContain("alice");
    expect(b.params).toContain("bob");
    expect(a.params).not.toContain("bob");
  });

  it("userOwned is an identity function at runtime", () => {
    expect(userOwned(fixture)).toBe(fixture);
  });
});

describe("db.system", () => {
  it("queries a non-user-owned table", () => {
    const { sql } = db.system.select(plainFixture).toSQL();
    expect(sql).toMatch(/scope_fixture/);
  });
});

describe("compile-time scope gate", () => {
  it("rejects the unsafe combinations (type errors below are the assertion)", () => {
    // @ts-expect-error db.system must reject a user-owned (branded) table so it
    // cannot be queried without a scope. If this stops being an error, the
    // guarantee is broken.
    db.system.select(ownedFixture);

    // @ts-expect-error db.forUser requires a user-owned (branded) table; passing
    // an unbranded table must not compile.
    db.forUser("user").select(plainFixture);

    expect(true).toBe(true);
  });
});
