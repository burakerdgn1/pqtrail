import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { cbomFromPackage, decisionsFromPackage, evaluationFromPackage, packageBodiesReadable, parsePackage } from "./package";
import { sealState } from "./Seal";
import { verifiedForPackage } from "./package";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = readFileSync(join(here, "../../../demo/wasm-verify/f4-package.json"), "utf8");

describe("package", () => {
  it("reads CBOM dependencies from the F4 evidence package", () => {
    const cbom = cbomFromPackage(pkg);
    expect(cbom.dependencies?.some((d) => d.ref === "file:src/hash.js")).toBe(true);
  });

  it("reads typed evaluation findings from the F4 evidence package", () => {
    const ev = evaluationFromPackage(pkg);
    expect(ev.findings.length).toBeGreaterThan(0);
    expect(ev.findings[0]?.ruleId).toMatch(/^TR02102/);
    expect(typeof ev.findings[0]?.message).toBe("string");
  });

  it("reads the risk-acceptance request from the F4 package", async () => {
    const rows = await decisionsFromPackage(pkg);
    const risk = rows.find((r) => r.kind === "risk-acceptance");
    expect(risk?.requester).toBe("ada");
    expect(risk?.approvals).toEqual(["bela", "cem"]);
    expect(risk?.fingerprint).toMatch(/^sha256:/);
  });

  it("rejects truncated JSON", () => {
    expect(() => parsePackage('{"bundle":')).toThrow(/package|json|truncat/i);
  });

  it("rejects a package that is missing the bundle", () => {
    expect(() =>
      parsePackage(JSON.stringify({ version: "pqtrail-package/v0.1", decisions: [], trust: [] })),
    ).toThrow(/bundle/i);
  });

  it("rejects a package whose version is not pqtrail-package/v0.1", () => {
    expect(() =>
      parsePackage(JSON.stringify({ version: "other", bundle: JSON.stringify({ artifacts: {} }), decisions: [], trust: [] })),
    ).toThrow(/version/i);
  });

  it("rejects package text larger than 32 MiB", () => {
    const huge = "x".repeat(32 * 1024 * 1024 + 1);
    expect(() => parsePackage(huge)).toThrow(/size|large|limit/i);
  });

  it("matches each request to approvals by that request's own digest", async () => {
    const reqA = statementEnvelope({
      predicateType: "https://pqtrail.dev/approval-request/v0.1",
      predicate: {
        kind: "risk-acceptance",
        fingerprint: "sha256:aaa",
        requester: { id: "ada" },
        issued: "2026-12-18",
        expires: "2027-01-17",
        reason: "first",
        severity: "high",
      },
    });
    const reqB = statementEnvelope({
      predicateType: "https://pqtrail.dev/approval-request/v0.1",
      predicate: {
        kind: "action",
        fingerprint: "sha256:bbb",
        requester: { id: "ada" },
        issued: "2026-12-18",
        expires: "2027-01-17",
        reason: "second",
        severity: "low",
      },
    });
    const digestA = await payloadDigest(reqA);
    const digestB = await payloadDigest(reqB);
    expect(digestA).not.toBe(digestB);
    const text = JSON.stringify({
      version: "pqtrail-package/v0.1",
      bundle: JSON.stringify({ artifacts: {} }),
      decisions: [
        reqA,
        reqB,
        statementEnvelope({
          predicateType: "https://pqtrail.dev/approval/v0.1",
          predicate: { requestDigest: digestA, approver: { id: "bela" } },
        }),
        statementEnvelope({
          predicateType: "https://pqtrail.dev/approval/v0.1",
          predicate: { requestDigest: digestB, approver: { id: "cem" } },
        }),
      ],
      trust: [],
    });
    const rows = await decisionsFromPackage(text);
    const first = rows.find((r) => r.kind === "risk-acceptance");
    const second = rows.find((r) => r.kind === "action");
    expect(first?.id).toBe(digestA);
    expect(first?.approvals).toEqual(["bela"]);
    expect(second?.id).toBe(digestB);
    expect(second?.approvals).toEqual(["cem"]);
  });

  it("rejects a package whose evaluation findings are not typed", () => {
    const text = packageWith({
      cbom: Buffer.from(JSON.stringify({ components: [], dependencies: [] }), "utf8").toString("base64"),
      evaluation: Buffer.from(JSON.stringify({ results: [{ findings: "nope" }] }), "utf8").toString("base64"),
    });
    expect(() => evaluationFromPackage(text)).toThrow(/finding|evaluation|package/i);
  });

  it("rejects a finding whose message or locations have the wrong type", () => {
    const text = packageWith({
      cbom: Buffer.from(JSON.stringify({ components: [], dependencies: [] }), "utf8").toString("base64"),
      evaluation: Buffer.from(
        JSON.stringify({
          results: [
            {
              findings: [
                {
                  ruleId: "R",
                  assetRef: "a",
                  severity: "high",
                  deadline: "2030-12-31",
                  message: { text: "bad" },
                  locations: [{ location: "src/a.ts", line: 1 }],
                },
              ],
            },
          ],
        }),
        "utf8",
      ).toString("base64"),
    });
    expect(() => evaluationFromPackage(text)).toThrow(/finding|message|evaluation|package/i);
  });

  it("rejects an empty evaluation object and a CBOM array", () => {
    const emptyEval = packageWith({
      cbom: Buffer.from(JSON.stringify({ components: [], dependencies: [] }), "utf8").toString("base64"),
      evaluation: Buffer.from(JSON.stringify({}), "utf8").toString("base64"),
    });
    expect(packageBodiesReadable(emptyEval)).toBe(false);
    expect(() => evaluationFromPackage(emptyEval)).toThrow(/evaluation|results|package/i);

    const arrayCBOM = packageWith({
      cbom: Buffer.from(JSON.stringify([]), "utf8").toString("base64"),
      evaluation: Buffer.from(JSON.stringify({ results: [{ findings: [] }] }), "utf8").toString("base64"),
    });
    expect(packageBodiesReadable(arrayCBOM)).toBe(false);
    expect(() => cbomFromPackage(arrayCBOM)).toThrow(/cbom|object|package/i);
  });

  it("does not mark the seal verified when the package bodies are unreadable", () => {
    const text = packageWith({
      cbom: Buffer.from(JSON.stringify({ components: [], dependencies: [] }), "utf8").toString("base64"),
      evaluation: Buffer.from(
        JSON.stringify({
          results: [
            {
              findings: [
                {
                  ruleId: "R",
                  assetRef: "a",
                  severity: "high",
                  deadline: "2030-12-31",
                  message: { text: "bad" },
                  locations: null,
                },
              ],
            },
          ],
        }),
        "utf8",
      ).toString("base64"),
    });
    const wasmOk = {
      ok: true as const,
      legacy: false,
      time: "",
      cbom: "",
      result: "",
      report: "",
      decisions: 0,
      statements: 0,
      decisionResults: [],
      checks: [
        "ed25519",
        "ml-dsa-65",
        "merkle-inclusion",
        "checkpoint",
        "witness-time",
        "trust-chain",
        "decision-validity",
      ].map((name) => ({ name, result: "passed" as const, keyId: "k", code: "" })),
      inclusion: [],
      witnesses: [],
    };
    expect(packageBodiesReadable(text)).toBe(false);
    expect(sealState(verifiedForPackage(text, wasmOk))).not.toBe("verified");
  });

  it("keeps the verifier's own failure for the corrupted signature sample", () => {
    const sample = readFileSync(join(here, "../../../demo/wasm-verify/corrupt-signature.json"), "utf8");
    expect(packageBodiesReadable(sample)).toBe(false);
    const failure = { ok: false as const, code: "evidence: signature verification failed", error: "Ed25519" };
    expect(verifiedForPackage(sample, failure)).toEqual(failure);
  });

  it("accepts a readable F4 package", () => {
    expect(packageBodiesReadable(pkg)).toBe(true);
  });

  it("rejects a CBOM whose components are not a list", () => {
    const text = packageWith({
      cbom: Buffer.from(JSON.stringify({ components: "nope" }), "utf8").toString("base64"),
      evaluation: Buffer.from(JSON.stringify({ results: [{ findings: [] }] }), "utf8").toString("base64"),
    });
    expect(() => cbomFromPackage(text)).toThrow(/cbom|component|package/i);
  });
});

function packageWith(artifacts: Record<string, string>): string {
  return JSON.stringify({
    version: "pqtrail-package/v0.1",
    bundle: JSON.stringify({ artifacts }),
    decisions: [],
    trust: [],
  });
}

function statementEnvelope(statement: unknown): string {
  const payload = Buffer.from(JSON.stringify(statement), "utf8").toString("base64");
  return JSON.stringify({ payload, payloadType: "application/vnd.in-toto+json" });
}

async function payloadDigest(raw: string): Promise<string> {
  const env = JSON.parse(raw) as { payload: string };
  const bytes = Buffer.from(env.payload, "base64");
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return (
    "sha256:" +
    [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("")
  );
}
