import { signIn } from "@/auth";
import { DEMO_PROVIDER_ID } from "@/lib/auth/demo";

/**
 * Sign-in page. Two ways in:
 *  - GitHub OAuth (the real provider; shown only when a GitHub app is configured)
 *  - "Explore as demo analyst" — one-click, no password, for recruiters.
 *
 * Deliberately unstyled; the design system arrives in a later phase.
 */

export const metadata = { title: "Sign in · Tribunal" };

const githubConfigured = Boolean(
  process.env.AUTH_GITHUB_ID && process.env.AUTH_GITHUB_SECRET,
);

export default async function SignInPage({
  searchParams,
}: {
  searchParams: Promise<{ callbackUrl?: string }>;
}) {
  const { callbackUrl } = await searchParams;
  const redirectTo = callbackUrl ?? "/dashboard";

  return (
    <main style={{ maxWidth: 360, margin: "6rem auto", padding: "0 1rem" }}>
      <h1>Sign in to Tribunal</h1>
      <p>
        Browse and run demo-tier lookups without an account. Sign in for live
        enrichment and to save your own API keys.
      </p>

      <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem", marginTop: "1.5rem" }}>
        {githubConfigured ? (
          <form
            action={async () => {
              "use server";
              await signIn("github", { redirectTo });
            }}
          >
            <button type="submit">Continue with GitHub</button>
          </form>
        ) : null}

        <form
          action={async () => {
            "use server";
            await signIn(DEMO_PROVIDER_ID, { redirectTo });
          }}
        >
          <button type="submit">Explore as demo analyst</button>
        </form>
      </div>
    </main>
  );
}
