# CLAUDE.md

Project conventions. Read `docs/BUILD-PLAN.md` for architecture and phase scope before starting any task.

## What this is

A SOC analyst workbench: indicator enrichment across many threat-intel sources, phishing email analysis, case management with an immutable audit trail, and a Sigma detection library mapped to MITRE ATT&CK. Public portfolio project, deployed on Vercel with Neon Postgres.

## Stack

Next.js 16 (App Router) · TypeScript strict · Drizzle ORM + Neon · Auth.js v5 · Tailwind v4 · shadcn/ui · TanStack Table · Zod · Vitest + MSW · Playwright · Upstash Redis · Leaflet · Recharts

Next 16 note (two things that already bit us): middleware is `proxy.ts`, not `middleware.ts` (renamed in 16); and `agentRules` must stay `false` in `next.config.ts` or the build rewrites `CLAUDE.md` on every run.

## Commands

```
pnpm dev              # dev server
pnpm typecheck        # tsc --noEmit
pnpm lint             # eslint
pnpm test             # vitest run
pnpm test:watch       # vitest
pnpm db:generate      # drizzle-kit generate
pnpm db:migrate       # drizzle-kit migrate
pnpm db:studio        # drizzle-kit studio
pnpm build            # next build
```

pnpm only. Never npm, never yarn. If you see `package-lock.json`, delete it.

## Hard rules

- English only. Code, comments, commit messages, UI copy, docs.
- No `any`. No `@ts-expect-error` without a comment explaining why and a linked issue. `strict: true` stays on.
- All outbound HTTP goes through `lib/net/safe-fetch.ts`. Never call `fetch` directly against a user-influenced URL, and never in an intel adapter. This is an SSRF control, not a convenience wrapper.
- Every upstream API response is parsed with Zod before it touches our types. Upstream shapes are untrusted input.
- Append-only tables are append-only. `case_events` and `detection_versions` are never updated or deleted, in application code or in migrations. A Postgres trigger enforces this; do not remove it.
- Every DB query is scoped. Use `db.forUser(userId)`. Never build an unscoped query against a user-owned table.
- Secrets never leave the server. No API key in a client component, a response body, a log line, or an error message. Redact in error paths.
- Never render untrusted HTML. Email bodies default to source view. If rendered at all, sandboxed iframe + restrictive CSP + DOMPurify.
- Never execute or auto-extract uploaded files. Hash first, cap size, sniff MIME, short TTL storage.
- Environment variables are validated by Zod at boot in `lib/env.ts`. Adding a var means adding it to the schema and to `.env.example`.

## Intel adapter contract

Every source lives in `lib/intel/sources/<id>.ts` and implements `IntelSource` from `lib/intel/types.ts`. An adapter:

- is a pure function of its inputs plus an injected key provider — no module-level state, no global config reads
- returns a `SourceVerdict` for every outcome, including `no_key`, `not_found`, `rate_limited`, `error`. Never throws for an expected upstream condition
- maps upstream data into `signals[]` with severity — the UI renders normalized signals, never raw payloads
- stores the raw response in `raw` for the disclosure panel, unmodified
- declares its own `weight` and `ttlSeconds`, and never reads another adapter's
- ships with a colocated `<id>.test.ts` using MSW fixtures. No test may make a real network call

Adding an adapter means registering it in `lib/intel/registry.ts` and nothing else. If a change requires editing shared code outside the adapter and the registry, stop and say so before proceeding.

## Testing

- Colocate tests next to source: `foo.ts` → `foo.test.ts`
- MSW for all upstream APIs. Fixtures in `lib/intel/sources/__fixtures__/`
- These need real coverage, not smoke tests: `lib/net/safe-fetch.ts` (hostile-input table), `lib/intel/score.ts` (verdict maths and overrides), the indicator parser, tenancy isolation
- Playwright covers exactly two flows: enrich an indicator end-to-end, and analyze an email end-to-end
- `pnpm typecheck && pnpm test` must pass before any commit

## Git

- Small commits, one logical change each. Conventional prefixes: `feat:` `fix:` `refactor:` `test:` `chore:` `docs:`
- Never commit `.env*` except `.env.example`
- Never force-push `main`

## Working style

- Read the relevant existing files before writing new ones. Match local patterns over generic ones.
- Stay inside the scope of the task. If you find an adjacent bug, note it in your summary rather than fixing it.
- If a task's acceptance criteria are ambiguous or the task seems to require a schema change that wasn't specified, ask before writing code.
- No new dependencies without saying which and why first. Prefer the standard library.
- When you finish, report: files changed, test results, anything you deliberately left out.

## Never

- Reference any former employer's infrastructure, hostnames, rule names, or internal terminology anywhere in this repo
- Commit real API keys or real captured intel responses containing customer data — fixtures are sanitized
- Add analytics, telemetry, or third-party scripts
- Store anything sensitive in localStorage
- Disable a CI gate to make a build pass
