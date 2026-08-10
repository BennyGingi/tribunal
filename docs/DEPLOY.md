# Deploy

Tribunal deploys on **Vercel** with **Neon Postgres**. Every PR gets a preview
deploy; merges to `main` deploy to production. CI (`.github/workflows/ci.yml`)
must be green to merge.

---

## 1. Neon setup

1. Create a project at [neon.tech](https://neon.tech). Pick the region closest to
   the Vercel deployment region to keep query latency low.
2. Note the **pooled** connection string (host contains `-pooler`). Tribunal uses
   the Neon serverless HTTP driver (`@neondatabase/serverless`), which is happy
   with the pooled endpoint and is the right choice for serverless functions.
3. Neon requires TLS — keep `?sslmode=require` on the URL.
4. **Preview branches (recommended):** enable the Neon–Vercel integration so each
   Vercel preview deploy gets its own Neon branch. This gives PRs an isolated
   database and keeps preview data out of production. The integration sets
   `DATABASE_URL` per environment for you.
5. Apply the schema before the first real deploy:
   ```
   pnpm db:generate   # if there are pending schema changes
   pnpm db:migrate    # applies migrations to the DATABASE_URL in your env
   ```
   Run this against production once, and against each long-lived branch. Migrations
   are not run during `next build` (see §4).

---

## 2. Vercel environment variables

Set these in **Project → Settings → Environment Variables**. The authoritative
schema is `lib/env.ts` (Zod-validated at boot); `.env.example` mirrors it.

| Variable             | Scope                       | Required | Notes                                                                 |
| -------------------- | --------------------------- | -------- | --------------------------------------------------------------------- |
| `DATABASE_URL`       | Production, Preview, Dev    | Yes¹     | Neon pooled connection string, `?sslmode=require`. Prefer the Neon–Vercel integration so previews get per-branch URLs. |
| `AUTH_SECRET`        | Production, Preview, Dev    | Yes¹     | ≥ 32 chars. Generate with `openssl rand -base64 32`. Use a distinct value per environment. |
| `AUTH_GITHUB_ID`     | Production, Preview         | No       | GitHub OAuth app client ID. Omit for demo-login-only. |
| `AUTH_GITHUB_SECRET` | Production, Preview         | No       | GitHub OAuth app client secret. |
| `NODE_ENV`           | —                           | No       | Set by Vercel/Next automatically; do not add it manually. |

¹ Required **at runtime**. They are intentionally **not** required for `next build`
— see §4.

**Adding a new variable** means adding it to the Zod schema in `lib/env.ts` and to
`.env.example` in the same change (project rule). Secrets are server-only: never
prefix one with `NEXT_PUBLIC_`.

### GitHub OAuth app

If you want real GitHub sign-in (demo login works without it):

1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth App.
2. **Authorization callback URL:** `https://<your-domain>/api/auth/callback/github`.
   Add a second OAuth app (or a callback) for preview URLs if you need OAuth on
   previews — preview domains are dynamic.
3. Put the client ID/secret into `AUTH_GITHUB_ID` / `AUTH_GITHUB_SECRET`.

---

## 3. Security headers

- Static headers (HSTS with preload, `X-Content-Type-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `X-Frame-Options`) are set in `next.config.ts`.
- The **Content-Security-Policy** is emitted per request by `proxy.ts` with a
  fresh nonce, because a nonce cannot be a static header. Production uses a
  nonce-locked `script-src`; development relaxes it for HMR. Rationale is
  documented inline in both files.
- HSTS `preload` takes effect only after you submit the domain to
  [hstspreload.org](https://hstspreload.org). Do that only once you are committed
  to HTTPS-only on the apex and all subdomains.

---

## 4. Why the build needs no database

CI builds with **no `DATABASE_URL` and no `AUTH_SECRET`**, and there is no dummy
secret in the workflow. `next build` compiles pages and API routes; it never opens
a database connection or mints a session, so those secrets are genuinely unneeded
at build time.

`lib/env.ts` validates the environment at module load and normally fails fast on a
missing secret. During `next build`, Next sets `NEXT_PHASE=phase-production-build`;
`lib/env.ts` detects that phase and fills any *missing* required secret with a
syntactically valid placeholder so the schema passes and the Neon client can be
constructed (the HTTP driver opens no socket until a query runs, which never
happens at build). Anything actually present in the environment still wins and is
still validated.

At runtime — dev server, `next start`, serverless invocation — the phase flag is
not set, validation is strict, and boot fails fast on a missing or malformed
variable. So Vercel production **must** have `DATABASE_URL` and `AUTH_SECRET` set;
the build-phase relaxation does not weaken runtime guarantees.

---

## 5. First production deploy checklist

- [ ] Neon project created; production `DATABASE_URL` (pooled) set in Vercel.
- [ ] `AUTH_SECRET` set (distinct per environment).
- [ ] Migrations applied to production (`pnpm db:migrate`).
- [ ] Demo user seeded if the demo login is exposed (`pnpm db:seed`).
- [ ] GitHub OAuth callback URL matches the production domain (if using GitHub).
- [ ] CI green on `main` (typecheck, lint, test, build, audit, Semgrep).
- [ ] Run the §8 pre-production security checklist from `docs/BUILD-PLAN.md`.
