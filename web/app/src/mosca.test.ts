import { describe, expect, it } from "vitest";
import { moscaFor, moscaBars } from "./mosca";

describe("mosca", () => {
  it("applies defaults to classical signatures and skips hashes", () => {
    const sig = moscaFor("signature");
    expect(sig).toEqual({ x: 5, y: 3, z: 4, atRisk: true });
    expect(moscaFor("hash")).toBeNull();
  });

  it("draws x+y against z as two bar widths", () => {
    const bars = moscaBars({ x: 5, y: 3, z: 4, atRisk: true });
    expect(bars.need).toBe(8);
    expect(bars.have).toBe(4);
    expect(bars.needPct).toBeGreaterThan(bars.havePct);
  });
});
