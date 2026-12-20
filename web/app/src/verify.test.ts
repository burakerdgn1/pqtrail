import { describe, expect, it } from "vitest";
import { acceptanceView } from "./accept";
import { sealState } from "./Seal";
import { humanError, parseVerifyOutput } from "./verify";

describe("parseVerifyOutput", () => {
  it("rejects truncated WASM JSON", () => {
    const result = parseVerifyOutput('{"ok":true');
    expect(result.ok).toBe(false);
  });

  it("treats ok true with missing decisionResults as failure", () => {
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: [],
        inclusion: [],
        witnesses: [],
      }),
    );
    expect(result.ok).toBe(false);
    expect(sealState(result)).not.toBe("verified");
    expect(() => acceptanceView({ status: "accepted", fingerprint: "sha256:aa" }, result)).not.toThrow();
    expect(acceptanceView({ status: "accepted", fingerprint: "sha256:aa" }, result).browser).toBe("unverified");
  });

  it("does not mark the seal verified when ok is true and checks is missing", () => {
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        decisionResults: [],
      }),
    );
    expect(result.ok).toBe(false);
    expect(sealState(result)).not.toBe("verified");
  });

  it("rejects ok true when a check or decision result is missing required fields", () => {
    const badCheck = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: [{ name: "ed25519" }],
        decisionResults: [],
      }),
    );
    expect(badCheck.ok).toBe(false);
    expect(sealState(badCheck)).not.toBe("verified");

    const badDecision = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: sevenChecks(),
        decisionResults: [{ id: "sha256:aa", valid: "yes" }],
      }),
    );
    expect(badDecision.ok).toBe(false);
    expect(sealState(badDecision)).not.toBe("verified");
  });

  it("rejects ok true when the seven named checks are missing or out of order", () => {
    const one = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: [{ name: "ed25519", result: "passed", keyId: "k", code: "" }],
        decisionResults: [],
        inclusion: [],
        witnesses: [],
      }),
    );
    expect(one.ok).toBe(false);
    expect(sealState(one)).not.toBe("verified");

    const swapped = sevenChecks();
    const first = swapped[0];
    swapped[0] = swapped[1];
    swapped[1] = first;
    const order = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: swapped,
        decisionResults: [],
        inclusion: [],
        witnesses: [],
      }),
    );
    expect(order.ok).toBe(false);
    expect(sealState(order)).not.toBe("verified");
  });

  it("accepts a well-formed ok true result", () => {
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: sevenChecks(),
        decisionResults: [
          { id: "sha256:aa", kind: "risk-acceptance", fingerprint: "sha256:bb", valid: true, reason: "" },
        ],
        inclusion: [],
        witnesses: [],
      }),
    );
    expect(result.ok).toBe(true);
    expect(sealState(result)).toBe("verified");
  });

  it("verifies only when ok is boolean true", () => {
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: "true",
        checks: [],
        decisionResults: [],
      }),
    );
    expect(result.ok).toBe(false);
    expect(sealState(result)).not.toBe("verified");
  });
});

describe("decision validity", () => {
  it("does not treat unsigned package decision text as browser-valid without WASM", () => {
    const view = acceptanceView({ status: "accepted", fingerprint: "sha256:aa" }, null, true);
    expect(view.browser).toBe("unverified");
    expect(view.browser).not.toBe("valid");
  });
});

describe("humanError", () => {
  it("uses a separate sentence when only Ed25519 failed", () => {
    const ed = humanError("evidence: signature verification failed", "en", "ed25519");
    const ml = humanError("evidence: signature verification failed", "en", "ml-dsa-65");
    expect(ed.toLowerCase()).toContain("ed25519");
    expect(ed.toLowerCase()).not.toContain("hybrid");
    expect(ml.toLowerCase()).toContain("ml-dsa-65");
    expect(ed).not.toBe(ml);
  });

  it("translates remaining known verifier codes and keeps German aligned", () => {
    expect(humanError("evidence: leaf hash does not match envelope", "en")).not.toMatch(
      /^Verification failed:/,
    );
    expect(humanError("evidence: malformed bundle", "de")).not.toMatch(/^Prüfung fehlgeschlagen:/);
    expect(humanError("evidence: legacy bundle without a post-quantum checkpoint signature", "en")).not.toMatch(
      /^Verification failed:/,
    );
  });

  it("does not print a raw remaining verifier code", () => {
    for (const code of [
      "evidence: key file already exists",
      "evidence: private key file permissions are wider than 0600",
      "evidence: invalid log origin name",
      "approval: two consumptions",
      "approval: consumption of risk-acceptance",
      "approval: parameters digest mismatch",
      "approval: consumption without an accepted approval",
      "approval: expires after deadline",
      "fingerprint: unhashable component",
      "trust: too few approvers",
      "trust: invalid key",
    ]) {
      expect(humanError(code, "en")).not.toMatch(/^Verification failed:/);
      expect(humanError(code, "de")).not.toMatch(/^Prüfung fehlgeschlagen:/);
    }
  });
});

function sevenChecks() {
  return [
    "ed25519",
    "ml-dsa-65",
    "merkle-inclusion",
    "checkpoint",
    "witness-time",
    "trust-chain",
    "decision-validity",
  ].map((name) => ({ name, result: "passed", keyId: "k", code: "" }));
}
