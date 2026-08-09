# ADR 0001 — Drizzle ORM and per-user query scoping

Status: Accepted · Date: 2026-08-09

## Context

The app is jsonb-heavy (enrichment payloads, verdict contributions, stage
results) and multi-tenant: many users, each owning cases, email analyses, and
detections. Two decisions needed pinning down before any domain tables land:
which data-access layer, and how to prevent one user's query from reading
another user's rows.

## Decision 1 — Drizzle over Prisma

Chosen: **Drizzle ORM + drizzle-kit**, on the Neon serverless HTTP driver.

Why, relative to Prisma:

- **SQL-transparent.** Drizzle queries read like the SQL they emit, which
  matters for the jsonb access patterns and for the index tuning the enrichment
  read paths will need. `.toSQL()` lets us assert generated SQL in unit tests —
  used already to prove the scoping filter is present.
- **Lighter runtime.** No query engine binary; a thin driver over Neon's HTTP
  interface, which suits serverless/Vercel cold starts.
- **Migrations as plain SQL.** drizzle-kit generates reviewable `.sql` files
  under version control, rather than an opaque migration format. Append-only
  triggers (Phase 4) will live alongside them.
- **Types without codegen round-trips.** Table types are inferred from the
  schema module directly.

Prisma's ergonomics and relation loading are nice, but the SQL transparency and
the testability of generated queries won the trade for this project.

## Decision 2 — `db.forUser(userId)` as a compile-time scope gate

Every read/write against a user-owned table must be filtered to one user's
rows, and **forgetting that filter should fail to compile**, not silently read
the whole table.

Mechanism (implemented in `lib/db/client.ts`):

- A user-owned table is tagged with a phantom `UserOwnedBrand` via
  `userOwned(table)`. The brand is a `unique symbol` property that exists only
  in the type system — zero runtime cost, `userOwned` is the identity function.
- The query surface is split:
  - `db.forUser(id)` accepts **only branded** tables and injects
    `where owner_id = id` on select/update/delete and sets `owner_id` on insert.
  - `db.system` accepts **only unbranded** tables (the auth/system tables).
    Passing a branded table resolves its parameter type to `never`, so it does
    not compile.
- Net effect: a user-owned table can be reached **only** through `forUser`.
  There is no unscoped method in the type surface that will accept it, so an
  accidental full-table read is not expressible.

This is verified in `lib/db/client.test.ts`: the generated SQL is asserted to
carry the `owner_id` filter and the caller's id, and two `@ts-expect-error`
cases assert that the unsafe combinations do not type-check.

## What this does NOT protect against

Stated plainly so the guarantee is not oversold:

- **`db.unsafe`** exposes the raw Drizzle client for migrations and legitimate
  system/cross-user queries. It can read anything. Keeping it out of
  request-path code is a review and lint concern, not a type-enforced one.
- **A wrong `userId`.** `forUser(x)` faithfully returns user `x`'s rows; if `x`
  is the wrong id, the data is still wrong. The guarantee is "always scoped to
  *a* user", not "scoped to the *right* user" — authn/authz choose the id.
- **Raw SQL.** Anything executed through `db.unsafe` or hand-written SQL bypasses
  the gate entirely.
- Postgres Row-Level Security is not used yet; scoping is enforced in the
  application layer. RLS may be added later as defense in depth.

## Consequences

- Adding a user-owned table (Phase 1+) means wrapping it in `userOwned()` and an
  `ownerId` column; the type system then forces every access through `forUser`.
- The tenancy isolation integration test promised in BUILD-PLAN §8 (user A
  cannot reach user B's rows) will exercise this end-to-end once cases exist.
