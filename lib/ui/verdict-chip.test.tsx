import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { VERDICT_BANDS, VerdictChip, type VerdictBand } from "@/lib/ui/verdict-chip";

/**
 * The whole point of the glyph channel is that a band cannot be reduced to its
 * colour. These tests lock that in: every band renders its own distinct glyph,
 * and malicious is the sole solid chip. A future change that tries to
 * differentiate bands by hue alone will fail here.
 */

const bands = Object.keys(VERDICT_BANDS) as VerdictBand[];

describe("VerdictChip glyphs", () => {
  it("renders the specified glyph for every band", () => {
    for (const band of bands) {
      const html = renderToStaticMarkup(<VerdictChip band={band} />);
      expect(html).toContain(VERDICT_BANDS[band].glyph);
    }
  });

  it("gives each band a glyph distinct from every other band", () => {
    const glyphs = bands.map((b) => VERDICT_BANDS[b].glyph);
    expect(new Set(glyphs).size).toBe(bands.length);
  });

  it("keeps the glyph even in glyph-only mode (no visible label to lean on)", () => {
    for (const band of bands) {
      const label = VERDICT_BANDS[band].label;
      const html = renderToStaticMarkup(<VerdictChip band={band} glyphOnly />);
      expect(html).toContain(VERDICT_BANDS[band].glyph);
      // The visible label span is gone...
      expect(html).not.toContain(`>${label}</span>`);
      // ...but the accessible name is preserved.
      expect(html).toContain(`Verdict: ${label}`);
    }
  });
});

describe("VerdictChip treatments", () => {
  it("marks malicious as the only solid-filled chip", () => {
    const solid = bands.filter((b) => VERDICT_BANDS[b].treatment === "solid");
    expect(solid).toEqual(["malicious"]);
  });

  it("exposes band and treatment on the rendered element", () => {
    const html = renderToStaticMarkup(<VerdictChip band="malicious" />);
    expect(html).toContain('data-band="malicious"');
    expect(html).toContain('data-treatment="solid"');
  });

  it("labels the verdict for assistive tech", () => {
    const html = renderToStaticMarkup(<VerdictChip band="suspicious" />);
    expect(html).toContain("Verdict: Suspicious");
  });
});
