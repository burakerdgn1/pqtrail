import { describe, expect, it } from "vitest";
import { datePos, milestones, tickLabel, tickOffset } from "./milestones";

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

  it("places same-year ticks on different x positions from the full date", () => {
    const june = datePos("2027-06-30");
    const december = datePos("2027-12-31");
    expect(june).not.toBe(december);
    expect(tickLabel("2027-06-30")).toBe("06-30");
    expect(tickLabel("2027-12-31")).toBe("12-31");
  });
});
