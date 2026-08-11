/**
 * Key providers. Adapters never read env or a session directly (CLAUDE.md); the
 * worker injects one of these `KeyProvider` functions into every `LookupInput`.
 *
 * Two implementations:
 *  - `createServerEnvKeyProvider` — our own keys for the allowlist of no-key or
 *    generous sources (abuse.ch family, Shodan InternetDB, NVD, ip-api). Reads
 *    the process environment through a source → env-var map. That map is empty
 *    until adapters land; each adapter that needs a server key adds its entry
 *    here AND to the Zod schema in `lib/env.ts` AND to `.env.example`.
 *  - `createSessionKeyProvider` — the signed-in user's BYOK keys. A Phase 2
 *    stub for now (see the TODO); it resolves nothing so live BYOK lookups are
 *    inert until the panel and the encrypted session cookie exist.
 */

import type { KeyProvider } from "./types";

/**
 * Source id → the env var holding our server-side key. Empty until adapters are
 * added. Every entry added here MUST also be added to the `serverSchema` in
 * `lib/env.ts` and to `.env.example`, or the boot-time env validation will not
 * cover it.
 */
export const SOURCE_ENV_VARS: Record<string, string> = {
  virustotal: "VIRUSTOTAL_API_KEY",
  abuseipdb: "ABUSEIPDB_API_KEY",
  greynoise: "GREYNOISE_API_KEY",
};

/**
 * Resolve our own server-side keys. Reads only the env vars named in `map`, so
 * a source with no server key (or one served BYOK-only) simply resolves
 * `undefined`. `env` and `map` are injectable for tests.
 */
export function createServerEnvKeyProvider(
  env: Record<string, string | undefined> = process.env,
  map: Record<string, string> = SOURCE_ENV_VARS,
): KeyProvider {
  return (sourceId) => {
    const varName = map[sourceId];
    return Promise.resolve(varName ? env[varName] : undefined);
  };
}

/**
 * Resolve the signed-in user's BYOK key for a source.
 *
 * TODO(phase-2): read the encrypted, httpOnly, session-scoped BYOK cookie
 * (BUILD-PLAN §4). Keys are decrypted server-side per request and are never
 * persisted, logged, or returned to the client. Until the BYOK panel ships this
 * resolves nothing.
 */
export function createSessionKeyProvider(): KeyProvider {
  return () => Promise.resolve(undefined);
}
