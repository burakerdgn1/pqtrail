import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  bandLayout,
  datePos,
  milestones,
  tickLabel,
  tickOffset,
  tickRow,
} from "./milestones";

const sameDatePairs = [
  ["2028-12-31", "BAFIN-AM-M-INVENTORY", "BAFIN-AM-M-THIRD-PARTY"],
  ["2029-12-31", "BAFIN-AM-M-RISK-ASSESSMENT", "BAFIN-AM-M-MIGRATION-PLAN"],
  ["2035-12-31", "BAFIN-AM-M-FULL-MIGRATION", "BSI-TR02102-1-CLASSIC-SIG"],
] as const;

describe("milestones", () => {
  it("includes BaFin 2029 risk assessment and migration plan with source sections", () => {
    const risk = milestones.find((m) => m.id === "BAFIN-AM-M-RISK-ASSESSMENT");
    const plan = milestones.find((m) => m.id === "BAFIN-AM-M-MIGRATION-PLAN");
    expect(risk?.date).toBe("2029-12-31");
    expect(risk?.source).toContain("3.2");
    expect(plan?.date).toBe("2029-12-31");
    expect(plan?.source).toContain("3.4");
  });

  it("includes BaFin 2035 full migration separately from the BSI signature date", () => {
    const full = milestones.find((m) => m.id === "BAFIN-AM-M-FULL-MIGRATION");
    const bsi = milestones.find((m) => m.id === "BSI-TR02102-1-CLASSIC-SIG");
    expect(full?.date).toBe("2035-12-31");
    expect(full?.source).toContain("BaFin");
    expect(bsi?.date).toBe("2035-12-31");
    expect(bsi?.source).toContain("BSI");
  });

  it("separates ticks that share a year", () => {
    const a = tickOffset("2029-12-31", "BAFIN-AM-M-RISK-ASSESSMENT");
    const b = tickOffset("2029-12-31", "BAFIN-AM-M-MIGRATION-PLAN");
    expect(a).not.toBe(b);
  });

  it("does not rely on the old 2.1 rem same-date spread", () => {
    for (const [date, first, second] of sameDatePairs) {
      const spread = Math.abs(tickOffset(date, first) - tickOffset(date, second));
      expect(spread).toBeLessThan(2.1);
      expect(Math.abs(tickOffset(date, first))).toBeLessThanOrEqual(bandLayout.sameDateMaxAbsOffsetRem);
      expect(Math.abs(tickOffset(date, second))).toBeLessThanOrEqual(bandLayout.sameDateMaxAbsOffsetRem);
    }
  });

  it("puts same-date ticks on different rows at least 24 CSS px apart", () => {
    expect(bandLayout.tickMinPx).toBeGreaterThanOrEqual(24);
    expect(bandLayout.rowPitchRem * 16).toBeGreaterThanOrEqual(24);
    for (const [date, first, second] of sameDatePairs) {
      const rowA = tickRow(date, first);
      const rowB = tickRow(date, second);
      expect(rowA).not.toBe(rowB);
      expect(Math.abs(rowA - rowB) * bandLayout.rowPitchRem * 16).toBeGreaterThanOrEqual(24);
    }
  });

  it("keeps the 2035 pair from shifting off the right edge", () => {
    expect(tickOffset("2035-12-31", "BAFIN-AM-M-FULL-MIGRATION")).toBeLessThanOrEqual(0);
    expect(tickOffset("2035-12-31", "BSI-TR02102-1-CLASSIC-SIG")).toBeLessThanOrEqual(0);
  });

  it("gives each band tick a 24 CSS px hit box", () => {
    const css = readFileSync(new URL("./app.css", import.meta.url), "utf8");
    const block = css.match(/(?:^|\n)\.band-tick \{[^}]+\}/)?.[0] ?? "";
    expect(block).toMatch(/min-width:\s*24px/);
    expect(block).toMatch(/min-height:\s*24px/);
    expect(block).toMatch(/(?:^|[^-])width:\s*24px/m);
    expect(block).toMatch(/(?:^|[^-])height:\s*24px/m);
    expect(block).not.toMatch(/width:\s*auto/);
    expect(block).not.toMatch(/height:\s*auto/);
  });

  it("reserves a threat-year strip above the tick rows", () => {
    expect(bandLayout.threatLabel).toBe("above-ticks");
    expect(bandLayout.tickOriginRem).toBeGreaterThanOrEqual(1.15);
    const css = readFileSync(new URL("./app.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.band-threat span \{[^}]*top:\s*0/s);
    expect(css).not.toMatch(/\.band-threat span \{[^}]*bottom:\s*1\.35rem/s);
  });

  it("places same-year ticks on different x positions from the full date", () => {
    const june = datePos("2027-06-30");
    const december = datePos("2027-12-31");
    expect(june).not.toBe(december);
    expect(tickLabel("2027-06-30")).toBe("06-30");
    expect(tickLabel("2027-12-31")).toBe("12-31");
  });
});
