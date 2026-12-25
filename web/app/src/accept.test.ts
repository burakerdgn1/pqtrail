import { describe, expect, it } from "vitest";
import { acceptanceView } from "./accept";
import type { DecisionResult, VerifyResult } from "./verify";

const accepted = {
  status: "accepted",
  fingerprint: "sha256:aa",
};

describe("acceptanceView", () => {
  it("does not treat a server acceptance as browser-valid before WASM", () => {
    const view = acceptanceView(accepted, null);
    expect(view.server).toBe("accepted");
    expect(view.browser).toBe("unverified");
  });

  it("binds the acceptance row to the matching WASM decision result", () => {
    const verified: VerifyResult = {
      ok: true,
      legacy: false,
      time: "2026-12-18T22:42:52Z",
      cbom: "sha256:1",
      result: "sha256:2",
      report: "sha256:3",
      decisions: 1,
      statements: 3,
      decisionResults: [
        { id: "sha256:r", kind: "risk-acceptance", fingerprint: "sha256:aa", valid: true, reason: "" },
      ],
      checks: [],
      inclusion: [],
      witnesses: [],
      warnings: [],
    };
    expect(acceptanceView(accepted, verified, false, true).browser).toBe("valid");
    verified.decisionResults[0].valid = false;
    expect(acceptanceView(accepted, verified, false, true).browser).toBe("invalid");
    expect(acceptanceView(accepted, verified).browser).toBe("unverified");
  });

  it("does not show a decision with a note as a valid acceptance", () => {
    const decision = { id: "sha256:r", kind: "risk-acceptance", fingerprint: "sha256:aa", valid: true, reason: "" };
    const view = (note: DecisionResult["note"]) => {
      const verified = { ok: true, decisionResults: [{ ...decision, note }] } as unknown as VerifyResult;
      return acceptanceView(accepted, verified, true, true).browser;
    };
    expect(view("unmatched: finding not in this scan")).toBe("unmatched");
    expect(view("consumed: action already applied")).toBe("consumed");
    expect(view(undefined)).toBe("valid");
  });

  it("binds a package acceptance even when the server status is still open", () => {
    const view = acceptanceView({ status: "open", fingerprint: "sha256:aa" }, null, true);
    expect(view.server).toBe("open");
    expect(view.browser).toBe("unverified");
  });

  it("does not throw when WASM ok is true and decisionResults is missing", () => {
    const broken = { ok: true } as unknown as VerifyResult;
    expect(() => acceptanceView(accepted, broken)).not.toThrow();
    expect(acceptanceView(accepted, broken).browser).toBe("unverified");
  });
});
