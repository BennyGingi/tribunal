import type { Metadata } from "next";
import type { ReactNode } from "react";
import { fontVariables } from "@/lib/fonts";
import "./globals.css";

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
