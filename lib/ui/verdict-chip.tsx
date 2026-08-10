import type { CSSProperties } from "react";

/**
 * VerdictChip — renders one of the five verdict bands exactly as the design
 * system specifies. Two signals always travel together so the band never
 * collapses to colour alone: a distinct glyph and a distinct fill treatment.
 *
 *   band          hue         glyph  treatment
 *   ----          ---         -----  ---------
 *   benign        blue        ◇      hairline outline (dimmest)
 *   low           violet      ◆      hairline outline + filled glyph
 *   suspicious    amber       ▲      outline + 12% tint wash
 *   malicious     red         ■      SOLID  (the only solid-filled chip)
 *   insufficient  slate       ⊘      dashed border + 45° hatch
 *
 * The verdict word is set in the display serif — per the design rules serif is
 * for the verdict word, screen titles, and case names, and nowhere else.
 */

export type VerdictBand =
  | "benign"
  | "low"
  | "suspicious"
  | "malicious"
  | "insufficient";

type Treatment = "outline" | "filled-glyph" | "tint" | "solid" | "hatch";

interface BandSpec {
  label: string;
  glyph: string;
  treatment: Treatment;
  /** The design token holding this band's hue. */
  cssVar: `--color-verdict-${VerdictBand}`;
}

/** The single source of truth for band appearance. Exported for tests. */
export const VERDICT_BANDS: Record<VerdictBand, BandSpec> = {
  benign: { label: "Benign", glyph: "◇", treatment: "outline", cssVar: "--color-verdict-benign" },
  low: { label: "Low", glyph: "◆", treatment: "filled-glyph", cssVar: "--color-verdict-low" },
  suspicious: {
    label: "Suspicious",
    glyph: "▲",
    treatment: "tint",
    cssVar: "--color-verdict-suspicious",
  },
  malicious: {
    label: "Malicious",
    glyph: "■",
    treatment: "solid",
    cssVar: "--color-verdict-malicious",
  },
  insufficient: {
    label: "Insufficient",
    glyph: "⊘",
    treatment: "hatch",
    cssVar: "--color-verdict-insufficient",
  },
};

/** Build the chip container style for a band's treatment. */
function chipStyle(spec: BandSpec): CSSProperties {
  const hue = `var(${spec.cssVar})`;
  const base: CSSProperties = {
    borderWidth: 1,
    borderStyle: "solid",
    borderColor: hue,
    color: hue,
    backgroundColor: "transparent",
  };

  switch (spec.treatment) {
    case "outline":
    case "filled-glyph":
      // Hairline outline. `filled-glyph` differs only in its glyph (◆ vs ◇).
      return base;
    case "tint":
      // Outline plus a 12% wash of the hue.
      return { ...base, backgroundColor: `color-mix(in srgb, ${hue} 12%, transparent)` };
    case "solid":
      // The only solid chip. Dark ink text rides on the bright fill (higher
      // contrast than white would give against this red).
      return {
        borderColor: hue,
        borderWidth: 1,
        borderStyle: "solid",
        backgroundColor: hue,
        color: "var(--color-ink)",
      };
    case "hatch":
      // Dashed border over a 45° hatch of the hue.
      return {
        ...base,
        borderStyle: "dashed",
        backgroundImage: `repeating-linear-gradient(45deg, color-mix(in srgb, ${hue} 22%, transparent) 0 4px, transparent 4px 8px)`,
      };
  }
}

/** Glyph colour: ink on the solid chip, otherwise the band hue. */
function glyphColor(spec: BandSpec): string {
  return spec.treatment === "solid" ? "var(--color-ink)" : `var(${spec.cssVar})`;
}

export interface VerdictChipProps {
  band: VerdictBand;
  /** Hide the verdict word, leaving glyph only (dense tables). */
  glyphOnly?: boolean;
  className?: string;
}

export function VerdictChip({ band, glyphOnly = false, className }: VerdictChipProps) {
  const spec = VERDICT_BANDS[band];
  return (
    <span
      data-band={band}
      data-treatment={spec.treatment}
      role="status"
      aria-label={`Verdict: ${spec.label}`}
      className={
        "inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-sm leading-none" +
        (className ? ` ${className}` : "")
      }
      style={chipStyle(spec)}
    >
      <span aria-hidden="true" style={{ color: glyphColor(spec) }}>
        {spec.glyph}
      </span>
      {glyphOnly ? null : <span className="font-display font-medium">{spec.label}</span>}
    </span>
  );
}
