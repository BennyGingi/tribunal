import type { Metadata } from "next";
import type { ReactNode } from "react";
import { fontVariables } from "@/lib/fonts";
import "./globals.css";

/**
 * Root layout stays render-agnostic. `force-dynamic` lives on the (app) route
 * group only (see `app/(app)/layout.tsx`), so authenticated routes get the
 * per-request nonce CSP while public routes (sign-in, redirects) remain free to
 * prerender.
 */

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
