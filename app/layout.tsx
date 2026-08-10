import type { Metadata } from "next";
import type { ReactNode } from "react";
import { fontVariables } from "@/lib/fonts";
import "./globals.css";

/**
 * Render every route dynamically.
 *
 * The Content-Security-Policy uses a per-request nonce (see `proxy.ts`): production
 * `script-src` trusts only `'nonce-…' 'strict-dynamic'`, with no `'unsafe-inline'`.
 * Next can only stamp that nonce onto its framework scripts while server-rendering a
 * request — a statically prerendered page has no request and therefore no nonce, so
 * its scripts would be blocked by that CSP. Opting the whole tree into dynamic
 * rendering is what makes the strict, no-`unsafe-inline` script policy actually work.
 * This is a cheap trade here: the app is an authenticated workbench whose pages are
 * already per-request (they resolve a session), so there is little static output to
 * give up.
 */
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: {
    default: "Tribunal",
    template: "%s · Tribunal",
  },
  description: "SOC analyst workbench — indicator enrichment, phishing analysis, case management.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${fontVariables} h-full antialiased`}>
      <body className="min-h-full flex flex-col font-sans bg-ink text-text">{children}</body>
    </html>
  );
}
