import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { emptyEvidence, evidenceReducer, packageDigest, verifiedForScreen, type EvidenceState } from "./evidence";
import { packageBodiesReadable } from "./package";
import { sealState } from "./Seal";
import type { VerifyOk } from "./verify";

const here = dirname(fileURLToPath(import.meta.url));
const f4 = readFileSync(join(here, "../../../demo/wasm-verify/f4-package.json"), "utf8");

describe("seal binding", () => {
  it("does not apply the valid F4 result to a readable forged package", async () => {
    const forged = forge(f4);
    expect(packageBodiesReadable(forged)).toBe(true);
    const verified = await verifiedF4();
    expect(sealState(verifiedForScreen(verified))).toBe("verified");

    // The server answers the next request for the same scan with other bytes.
    const swapped = evidenceReducer(verified, { type: "package", projectId: "a", scanId: "s1", text: forged });
    expect(verifiedForScreen(swapped)).toBeNull();
    const hashed = evidenceReducer(swapped, { type: "digest", text: forged, digest: await packageDigest(forged) });
    expect(verifiedForScreen(hashed)).toBeNull();

    // Even a record that survived must not light the seal for other bytes.
    const kept = { ...hashed, record: verified.record };
    expect(verifiedForScreen(kept)).toBeNull();
    expect(sealState(verifiedForScreen(kept))).toBe("unverified");
  });

  it("clears the result and the package when the project changes", async () => {
    const next = evidenceReducer(await verifiedF4(), { type: "project", projectId: "b" });
    expect(next.record).toBeNull();
    expect(next.screen).toEqual({ projectId: "b", scanId: "", text: "", digest: "" });
    expect(sealState(verifiedForScreen(next))).toBe("unverified");
  });

  it("clears the result and the package when the scan changes", async () => {
    const next = evidenceReducer(await verifiedF4(), { type: "package", projectId: "a", scanId: "s2", text: "" });
    expect(next.record).toBeNull();
    expect(next.screen.text).toBe("");
  });

  it("does not apply a late result to the package that replaced the verified one", async () => {
    const forged = forge(f4);
    const digest = await packageDigest(f4);
    const started = await onScreen("a", "s1", f4);
    const late = { type: "verified", record: { projectId: "a", scanId: "s1", digest, result: f4Result() } } as const;

    const swapped = evidenceReducer(started, { type: "package", projectId: "a", scanId: "s1", text: forged });
    expect(evidenceReducer(swapped, late).record).toBeNull();
    const hashed = evidenceReducer(swapped, { type: "digest", text: forged, digest: await packageDigest(forged) });
    expect(evidenceReducer(hashed, late).record).toBeNull();

    const other = await onScreen("b", "s9", f4);
    expect(evidenceReducer(other, late).record).toBeNull();
  });

  it("ignores a late digest and a late package of another project", async () => {
    const forged = forge(f4);
    const state = await onScreen("a", "s1", forged);
    const late = evidenceReducer(state, { type: "digest", text: f4, digest: await packageDigest(f4) });
    expect(late.screen.digest).toBe(await packageDigest(forged));
    const stale = evidenceReducer(state, { type: "package", projectId: "b", scanId: "s9", text: f4 });
    expect(stale.screen).toEqual(state.screen);
  });

  it("keeps the result when the same package is loaded again or another package is verified", async () => {
    const verified = await verifiedF4();
    const again = evidenceReducer(verified, { type: "package", projectId: "a", scanId: "s1", text: f4 });
    expect(sealState(verifiedForScreen(again))).toBe("verified");
    const sample = evidenceReducer(verified, {
      type: "verified",
      record: { projectId: "a", scanId: "s1", digest: await packageDigest("other"), result: { ok: false, code: "x", error: "x" } },
    });
    expect(sealState(verifiedForScreen(sample))).toBe("verified");
  });

  it("does not light the seal when no package is on screen", async () => {
    const digest = await packageDigest(f4);
    const state = evidenceReducer(emptyEvidence, {
      type: "verified",
      record: { projectId: "", scanId: "", digest, result: f4Result() },
    });
    expect(verifiedForScreen(state)).toBeNull();
  });

  it("hashes the UTF-8 bytes and refuses text that UTF-8 cannot carry", async () => {
    expect(await packageDigest("abc")).toBe("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    await expect(packageDigest("\ud800")).rejects.toThrow(/unicode/i);
  });
});

async function onScreen(projectId: string, scanId: string, text: string): Promise<EvidenceState> {
  const digest = await packageDigest(text);
  return [
    { type: "project", projectId } as const,
    { type: "package", projectId, scanId, text } as const,
    { type: "digest", text, digest } as const,
  ].reduce(evidenceReducer, emptyEvidence);
}

async function verifiedF4(): Promise<EvidenceState> {
  return evidenceReducer(await onScreen("a", "s1", f4), {
    type: "verified",
    record: { projectId: "a", scanId: "s1", digest: await packageDigest(f4), result: f4Result() },
  });
}

/** Same package shape, one signed artifact changed: critical becomes low. */
function forge(text: string): string {
  const pkg = JSON.parse(text);
  const bundle = JSON.parse(pkg.bundle);
  const evaluation = JSON.parse(Buffer.from(bundle.artifacts.evaluation, "base64").toString("utf8"));
  evaluation.results[0].findings[0].severity = "low";
  evaluation.results[0].findings[0].message = "FORGED";
  bundle.artifacts.evaluation = Buffer.from(JSON.stringify(evaluation), "utf8").toString("base64");
  pkg.bundle = JSON.stringify(bundle);
  return JSON.stringify(pkg);
}

function f4Result(): VerifyOk {
  return {
    ok: true,
    legacy: false,
    time: "2026-12-18T22:42:52Z",
    cbom: "sha256:1",
    result: "sha256:2",
    report: "sha256:3",
    decisions: 0,
    statements: 0,
    decisionResults: [],
    checks: ["ed25519", "ml-dsa-65", "merkle-inclusion", "checkpoint", "witness-time", "trust-chain", "decision-validity"].map(
      (name) => ({ name, result: "passed", keyId: "k", code: "" }),
    ),
    inclusion: [],
    witnesses: [],
    warnings: [],
  };
}
