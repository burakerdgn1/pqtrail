import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { acceptanceView } from "./accept";
import { sealState, witnessLine } from "./Seal";
import { humanError, parseVerifyOutput, verifyPackage, warningText, type VerifyOk } from "./verify";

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

  it("does not light the verified seal when a named check is unchecked", () => {
    const checks = sevenChecks();
    checks[4] = { name: "witness-time", result: "unchecked", keyId: "", code: "" };
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks,
        decisionResults: [],
        inclusion: [],
        witnesses: [],
      }),
    );
    expect(result.ok).toBe(true);
    expect(sealState(result)).not.toBe("verified");
    expect(sealState(result)).toBe("unverified");
  });

  it("rejects an ok result that contradicts itself", () => {
    const decision = { id: "sha256:aa", kind: "risk-acceptance", fingerprint: "sha256:bb", valid: true, reason: "" };
    const invalid = { ...decision, valid: false, reason: "expired" };
    const failed = sevenChecks();
    failed[6] = { ...failed[6], result: "failed", code: "expired" };
    const unchecked = sevenChecks();
    unchecked[6] = { ...unchecked[6], result: "unchecked" };
    const ok = { ok: true, checks: sevenChecks(), decisionResults: [decision], inclusion: [], witnesses: [], warnings: [] };
    expect(parseVerifyOutput(JSON.stringify(ok)).ok).toBe(true);
    for (const [name, change] of Object.entries({
      "valid with a reason": { decisionResults: [{ ...decision, reason: "expired" }] },
      "invalid while decision-validity passed": { decisionResults: [invalid] },
      "invalid while decision-validity is unchecked": { decisionResults: [decision, invalid], checks: unchecked },
      "invalid with a note": { decisionResults: [{ ...invalid, note: "consumed: action already applied" }], checks: failed },
      "an error text": { error: "entry cbom: evidence: signature verification failed" },
      "a failure code": { code: "evidence: signature verification failed" },
      "insufficient without such a decision": { code: "insufficient" },
      "a code that is not text": { code: 1 },
      "a cbom that is not text": { cbom: 1 },
      "a time that is not text": { time: null },
    })) {
      const result = parseVerifyOutput(JSON.stringify({ ...ok, ...change }));
      expect(result.ok === false && result.code, name).toBe("schema");
    }
  });

  it("keeps an ok result whose decision failed the way the verifier reports it", () => {
    const checks = sevenChecks();
    checks[6] = { ...checks[6], result: "failed", code: "insufficient" };
    const result = parseVerifyOutput(
      JSON.stringify({
        ok: true,
        code: "insufficient",
        checks,
        decisionResults: [{ id: "sha256:aa", kind: "action", fingerprint: "", valid: false, reason: "insufficient" }],
        inclusion: [],
        witnesses: [],
        warnings: [],
      }),
    );
    expect(result.ok).toBe(true);
    expect(sealState(result)).toBe("failed");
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

describe("decision notes", () => {
  const consumed = "consumed: action already applied";
  const unmatched = "unmatched: finding not in this scan";
  const parse = (extra: object) =>
    parseVerifyOutput(
      JSON.stringify({
        ok: true,
        checks: sevenChecks(),
        decisionResults: [{ id: "sha256:aa", kind: "action", fingerprint: "", valid: true, reason: "", ...extra }],
      }),
    );

  it("keeps the two known notes and treats a missing field as none", () => {
    for (const note of [consumed, unmatched]) {
      const result = parse({ note });
      expect(result.ok === true && result.decisionResults[0].note).toBe(note);
    }
    const none = parse({});
    expect(none.ok).toBe(true);
    expect(none.ok === true && none.decisionResults[0].note).toBeUndefined();
  });

  it("rejects a note that is not text", () => {
    for (const note of [1, null, true, {}, [consumed]]) {
      const result = parse({ note });
      expect(result.ok === false && result.code, JSON.stringify(note)).toBe("schema");
    }
  });

  it("rejects a note text it does not know", () => {
    for (const note of ["", "accepted", consumed + " ", "Consumed: action already applied", "<b>valid</b>", "toString"]) {
      const result = parse({ note });
      expect(result.ok === false && result.code, note).toBe("schema");
      expect(sealState(result), note).toBe("failed");
    }
  });

  it("knows exactly the notes the verifier can write", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const source = readFileSync(join(here, "../../../internal/approval/types.go"), "utf8");
    const body = /func \(s Status\) Note\(\) string \{([\s\S]*?)\n\}/.exec(source)?.[1] ?? "";
    const notes = [...body.matchAll(/return "([^"]+)"/g)].map((m) => m[1]);
    expect(notes).toEqual([consumed, unmatched]);
    for (const note of notes) {
      expect(parse({ note }).ok, note).toBe(true);
    }
  });
});

describe("warnings", () => {
  const ok = { ok: true, checks: sevenChecks(), decisionResults: [], inclusion: [], witnesses: [] };

  it("keeps the verifier warnings and treats a missing field as none", () => {
    const warned = parseVerifyOutput(JSON.stringify({ ...ok, warnings: ["revocation not checked: no log"] }));
    expect(warned.ok === true && warned.warnings).toEqual(["revocation not checked: no log"]);
    const none = parseVerifyOutput(JSON.stringify(ok));
    expect(none.ok === true && none.warnings).toEqual([]);
  });

  it("rejects warnings that are not a string list", () => {
    for (const warnings of ["text", [1], null, {}]) {
      const result = parseVerifyOutput(JSON.stringify({ ...ok, warnings }));
      expect(result.ok).toBe(false);
      expect(result.ok === false && result.code).toBe("schema");
    }
  });

  it("explains the revocation warning in English and German and shows an unknown one", () => {
    expect(warningText("revocation not checked: no log", "en")).toMatch(/revo/i);
    expect(warningText("revocation not checked: no log", "de")).toMatch(/Widerruf/);
    expect(warningText("consumption history not checked: no log", "en")).toMatch(/earlier use/i);
    expect(warningText("consumption history not checked: no log", "de")).toMatch(/frühere Verwendung/);
    expect(warningText("legacy consumption without useID", "en")).toMatch(/second use would look like/);
    expect(warningText("legacy consumption without useID", "de")).toMatch(/ohne Kennung/);
    expect(warningText("consumption repeated in the package: 3 records count once", "en")).toMatch(/3 records of the same use/);
    expect(warningText("consumption repeated in the package: 3 records count once", "de")).toMatch(/3 Einträge/);
    expect(warningText("consumption repeated in the package: x records count once", "en")).toMatch(/: x records/);
    expect(warningText("something new", "en")).toContain("something new");
    expect(warningText("something new", "de")).toContain("something new");
  });
});

describe("verifyPackage", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("does not mix the output of two overlapping runs", async () => {
    stubRuntime();
    const [a, b] = await Promise.all([verifyPackage("package-a"), verifyPackage("package-b")]);
    expect(a.ok === false && a.error).toBe("package-a");
    expect(b.ok === false && b.error).toBe("package-b");
  });

  it("gives the sample witness key only to a sample package that a witness signed", async () => {
    stubRuntime();
    const demo = join(dirname(fileURLToPath(import.meta.url)), "../../../demo/wasm-verify");
    await verifyPackage(readFileSync(join(demo, "valid-package.json"), "utf8"), "sample");
    expect(EchoGo.witnesses).toEqual(["/demo/witness.vkey"]);
    for (const name of ["unwitnessed-package.json", "corrupt-signature.json"]) {
      await verifyPackage(readFileSync(join(demo, name), "utf8"), "sample");
      expect(EchoGo.witnesses, name).toEqual([]);
    }
    await verifyPackage("not a package", "sample");
    expect(EchoGo.witnesses).toEqual([]);
    await verifyPackage("not a package", "f4");
    expect(EchoGo.witnesses).toEqual(["/demo/f4-witness.vkey"]);
  });
});

/** Every fetched file reads as its own URL. */
function stubRuntime() {
  vi.stubGlobal("document", { querySelector: () => ({}) });
  vi.stubGlobal("fetch", async (url: string) => ({ ok: true, text: async () => url, arrayBuffer: async () => new ArrayBuffer(0) }));
  vi.stubGlobal("fs", {});
  vi.stubGlobal("WebAssembly", { instantiate: async () => ({ instance: {} }) });
  vi.stubGlobal("Go", EchoGo);
}

/** Stands in for the Go runtime: reads stdin after a tick, answers with the package text. */
class EchoGo {
  static witnesses: string[] = [];
  importObject = {};
  async run() {
    await new Promise((r) => setTimeout(r, 5));
    const buf = new Uint8Array(1 << 20);
    let n = 0;
    globalThis.fs.read(0, buf, 0, buf.length, null, (_err, got) => {
      n = got ?? 0;
    });
    const req = JSON.parse(new TextDecoder().decode(buf.subarray(0, n)) || "{}");
    EchoGo.witnesses = req.witnesses;
    await new Promise((r) => setTimeout(r, 5));
    const line = JSON.stringify({ ok: false, code: "echo", error: req.package ?? "empty stdin" }) + "\n";
    globalThis.fs.writeSync(1, new TextEncoder().encode(line));
  }
}

describe("decision validity", () => {
  it("does not treat unsigned package decision text as browser-valid without WASM", () => {
    const view = acceptanceView({ status: "accepted", fingerprint: "sha256:aa" }, null, true);
    expect(view.browser).toBe("unverified");
    expect(view.browser).not.toBe("valid");
  });
});

describe("witnessLine", () => {
  it("names the witness and writes the time when both are present", () => {
    const line = witnessLine("en", okResult({
      time: "2026-12-20T08:00:00Z",
      witnesses: [{ name: "witness-a", time: "2026-12-20T08:00:00Z" }],
    }));
    expect(line).toContain("Witness time");
    expect(line).toContain("witness-a");
    expect(line).toContain("2026-12-20T08:00:00Z");
    expect(line.toLowerCase()).not.toContain("self-declared");

    const de = witnessLine("de", okResult({
      time: "2026-12-20T08:00:00Z",
      witnesses: [{ name: "witness-a", time: "2026-12-20T08:00:00Z" }],
    }));
    expect(de).toContain("Zeugenzeit");
    expect(de).toContain("witness-a");
    expect(de).toContain("2026-12-20T08:00:00Z");
  });

  it("labels a dated self-declaration as self-declared and writes the date", () => {
    const line = witnessLine("en", okResult({ time: "2026-11-01T12:00:00Z", witnesses: [] }));
    expect(line).toContain("Self-declared time");
    expect(line).toContain("2026-11-01T12:00:00Z");
    expect(line).not.toContain("Witness time");

    const de = witnessLine("de", okResult({ time: "2026-11-01T12:00:00Z", witnesses: [] }));
    expect(de).toContain("Selbst angegebene Zeit");
    expect(de).toContain("2026-11-01T12:00:00Z");
    expect(de).not.toContain("Zeugenzeit");
  });

  it("says there is no time when a self-declaration has no date", () => {
    const line = witnessLine("en", okResult({ time: "", witnesses: [] }));
    expect(line.toLowerCase()).toContain("self-declared");
    expect(line.toLowerCase()).toContain("no time");
    expect(line).not.toContain("Witness time");
    expect(line.toLowerCase()).not.toContain("witness time");

    const de = witnessLine("de", okResult({ time: "", witnesses: [] }));
    expect(de).toContain("Selbst angegeben");
    expect(de.toLowerCase()).toMatch(/keine zeit/);
    expect(de).not.toContain("Zeugenzeit");
  });

  it("does not present a time source before verification succeeds", () => {
    expect(witnessLine("en", null)).toBe("Evidence time: not yet verified in this browser");
    expect(witnessLine("de", null)).toBe("Nachweiszeit: in diesem Browser noch nicht geprüft");
    expect(witnessLine("en", { ok: false, code: "evidence: malformed bundle", error: "bad" })).toBe(
      "Evidence time: not yet verified in this browser",
    );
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

  it("says that a consumption without a witness time leaves the approval's validity unknown", () => {
    const code = "consumption time not witnessed";
    expect(humanError(code, "en", "decision-validity")).toBe(
      "No trusted witness confirms when the approval was used, so it is not known whether it was still valid then.",
    );
    expect(humanError(code, "de", "decision-validity")).toBe(
      "Kein vertrauenswürdiger Zeuge bestätigt, wann die Freigabe verwendet wurde; ob sie dann noch gültig war, ist nicht bekannt.",
    );
  });

  it("does not print a raw remaining verifier code", () => {
    for (const code of [
      "evidence: key file already exists",
      "evidence: private key file permissions are wider than 0600",
      "evidence: invalid log origin name",
      "approval: multiple consumptions",
      "approval: consumption of risk-acceptance",
      "approval: parameters digest mismatch",
      "approval: consumption without an accepted approval",
      "approval: expires after deadline",
      "fingerprint: unhashable component",
      "trust: too few approvers",
      "trust: invalid key",
      "decision time not witnessed",
      "consumption time not witnessed",
      "evidence time after witness time",
      "evidence time older than max skew",
      "revoked in log",
    ]) {
      expect(humanError(code, "en")).not.toMatch(/^Verification failed:/);
      expect(humanError(code, "de")).not.toMatch(/^Prüfung fehlgeschlagen:/);
    }
  });
});

function okResult(partial: Partial<VerifyOk> = {}): VerifyOk {
  return {
    ok: true,
    legacy: false,
    time: "",
    cbom: "",
    result: "",
    report: "",
    decisions: 0,
    statements: 0,
    decisionResults: [],
    checks: sevenChecks(),
    inclusion: [],
    witnesses: [],
    warnings: [],
    ...partial,
  };
}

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
