import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { can } from "@/lib/auth/authorize";

/**
 * BYOK key settings — a live-tier feature. This is the authoritative access
 * check: `proxy.ts` optimistically lets any request with a session cookie
 * through, but only `user`/`admin` may persist keys, so demo and anonymous
 * viewers are redirected here on the server. Placeholder UI for Phase 0; the
 * panel itself lands in Phase 2.
 */

export const metadata = { title: "API keys · Tribunal" };

export default async function KeysPage() {
  const session = await auth();
  const viewer = session?.user ? { role: session.user.role } : null;

  if (!can(viewer, "persist_byok_key")) {
    redirect("/signin?callbackUrl=/settings/keys");
  }

  return (
    <main style={{ maxWidth: 640, margin: "3rem auto", padding: "0 1rem" }}>
      <h1>API keys</h1>
      <p>Bring-your-own-key management arrives in Phase 2.</p>
    </main>
  );
}
