import { IBM_Plex_Sans, JetBrains_Mono, Spectral } from "next/font/google";

/**
 * The three typefaces of the design system, self-hosted by next/font (fonts are
 * downloaded at build time and served from our own origin — no CDN request at
 * runtime). Each exposes a CSS variable that `app/globals.css` maps onto the
 * `--font-display` / `--font-sans` / `--font-mono` design tokens.
 *
 * Roles (design-system rules): Spectral is the display serif for the verdict
 * word, screen titles, and case names only; IBM Plex Sans is body; JetBrains
 * Mono carries every indicator, hash, and email header.
 */

export const display = Spectral({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  style: ["normal", "italic"],
  variable: "--font-spectral",
  display: "swap",
});

export const sans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-plex-sans",
  display: "swap",
});

export const mono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "700"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

/** Space-separated variable classes to place on the <html> element. */
export const fontVariables = `${display.variable} ${sans.variable} ${mono.variable}`;
