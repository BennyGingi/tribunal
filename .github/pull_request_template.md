<!--
  Keep PRs small and single-purpose (see CLAUDE.md → Git). Delete sections that
  do not apply, but do not delete the security checklist — tick it or say N/A.
-->

## What & why

<!-- One or two sentences. What changes, and what it's for. Link the phase/task
     from docs/BUILD-PLAN.md if relevant. -->

## How to verify

<!-- The reviewer's fast path: commands to run, the screen to open, the case to
     click through. -->

## CI

- [ ] `pnpm typecheck && pnpm test` pass locally
- [ ] `pnpm lint` clean
- [ ] `pnpm build` succeeds

## Security checklist (docs/BUILD-PLAN.md §8)

Tick what applies, mark the rest **N/A**. Do not remove items.

- [ ] **SSRF** — all outbound HTTP goes through `lib/net/safe-fetch.ts`; no direct
      `fetch` against a user-influenced URL, none inside an intel adapter.
- [ ] **Upstream parsing** — every upstream response is Zod-parsed before it
      touches our types.
- [ ] **Secrets** — no API key or secret in a client component, response body,
      log line, or error message; redacted on error paths.
- [ ] **Tenancy** — every query against a user-owned table uses `db.forUser(userId)`;
      no unscoped access. Cross-tenant isolation still holds.
- [ ] **Append-only** — no UPDATE/DELETE against `case_events` or
      `detection_versions` in code or migrations; the enforcing trigger is intact.
- [ ] **Untrusted HTML** — email bodies default to source view; any rendering is a
      sandboxed iframe + restrictive CSP + DOMPurify.
- [ ] **File handling** — uploads are hash-first, size-capped, MIME-sniffed, short
      TTL; never executed, never auto-extracted.
- [ ] **Env** — new environment variables are added to `lib/env.ts` (Zod) and
      `.env.example`.
- [ ] **Headers / CSP** — no new inline script; if a CSP directive was loosened,
      it is documented in `next.config.ts` / `proxy.ts` with the reason.
- [ ] **No telemetry** — no analytics, tracking, or third-party scripts added; no
      former-employer names, hostnames, or terminology anywhere.

## Notes for the reviewer

<!-- Anything deliberately left out, follow-ups, adjacent bugs you spotted but did
     not fix (per CLAUDE.md working style). -->
