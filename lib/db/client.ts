import { neon } from "@neondatabase/serverless";
import { eq, type InferInsertModel } from "drizzle-orm";
import { drizzle, type NeonHttpDatabase } from "drizzle-orm/neon-http";
import type { PgColumn, PgTable } from "drizzle-orm/pg-core";
import { env } from "@/lib/env";
import * as schema from "@/lib/db/schema";

/**
 * Database client and per-user query scoping.
 *
 * Scoping goal (BUILD-PLAN.md): every query against a user-owned table must be
 * filtered to one user's rows, and forgetting that filter should be a
 * *compile-time* error, not a silent full-table read.
 *
 * How the type guarantee works:
 *  - A user-owned table is tagged with a phantom `UserOwnedBrand` via
 *    `userOwned(table)`. The brand carries no runtime data.
 *  - The normal query surface is split in two. `db.forUser(id)` accepts only
 *    branded tables and injects `where owner_id = id` (and sets owner_id on
 *    insert). `db.system` accepts only *un*branded tables (auth/system tables);
 *    passing a branded table there resolves the parameter type to `never`, so
 *    it fails to compile.
 *  - Therefore a user-owned table can be reached only through `forUser`. There
 *    is no unscoped method that will accept it. "Forgetting the scope" is not
 *    expressible.
 *
 * What this does NOT protect against (documented, not hidden):
 *  - `db.unsafe` is the raw Drizzle client, needed for migrations and genuine
 *    cross-user/system queries. It can read anything. It is deliberately named
 *    and should never appear in request-path code — that boundary is a review
 *    and lint concern, not something the type system enforces.
 *  - A wrong `userId` passed to `forUser` still returns that user's rows. The
 *    guarantee is "always scoped to *a* user", not "scoped to the *right*
 *    user"; authentication/authorization decide which id is correct.
 *  - There are no user-owned tables yet (Phase 1). The mechanism and its types
 *    exist now and are exercised by a fixture table in the tests.
 */

declare const USER_OWNED: unique symbol;

/** Phantom brand marking a table as owner-scoped. Carries no runtime data. */
export interface UserOwnedBrand {
  readonly [USER_OWNED]: true;
}

/** A table that has an `ownerId` column and is branded owner-scoped. */
export type UserOwnedTable = PgTable & { ownerId: PgColumn } & UserOwnedBrand;

/** Resolves to `never` for branded tables, so `db.system` rejects them. */
type NotUserOwned<T> = T extends UserOwnedBrand ? never : T;

/**
 * Tag a table as user-owned. Requires an `ownerId` column at the type level.
 * Apply this to every owner-scoped table so `forUser` will accept it and
 * `system` will refuse it.
 */
export function userOwned<T extends PgTable & { ownerId: PgColumn }>(table: T): T & UserOwnedBrand {
  return table as T & UserOwnedBrand;
}

type Database = NeonHttpDatabase<typeof schema>;

export function makeScope(database: Database) {
  return {
    /** Query helpers pre-scoped to one user's rows. */
    forUser(userId: string) {
      return {
        select<T extends UserOwnedTable>(table: T) {
          return database
            .select()
            .from(table as PgTable)
            .where(eq(table.ownerId, userId));
        },
        insert<T extends UserOwnedTable>(table: T, value: Omit<InferInsertModel<T>, "ownerId">) {
          const withOwner = { ...value, ownerId: userId } as InferInsertModel<T>;
          return database.insert(table).values(withOwner);
        },
        update<T extends UserOwnedTable>(table: T, value: Partial<InferInsertModel<T>>) {
          return database.update(table).set(value).where(eq(table.ownerId, userId));
        },
        delete<T extends UserOwnedTable>(table: T) {
          return database.delete(table).where(eq(table.ownerId, userId));
        },
      };
    },
    /** Query helpers for system/auth tables, which reject user-owned tables. */
    system: {
      select<T extends PgTable>(table: NotUserOwned<T>) {
        return database.select().from(table as PgTable);
      },
      insert<T extends PgTable>(table: NotUserOwned<T>) {
        return database.insert(table as PgTable);
      },
      update<T extends PgTable>(table: NotUserOwned<T>) {
        return database.update(table as PgTable);
      },
      delete<T extends PgTable>(table: NotUserOwned<T>) {
        return database.delete(table as PgTable);
      },
    },
  };
}

const rawDb: Database = drizzle(neon(env.DATABASE_URL), { schema });

/**
 * Application database client.
 *  - `db.forUser(id)` — scoped access to user-owned tables.
 *  - `db.system`      — access to system/auth tables (rejects owned tables).
 *  - `db.unsafe`      — raw Drizzle client for migrations/system code only.
 */
export const db = {
  ...makeScope(rawDb),
  unsafe: rawDb,
};
