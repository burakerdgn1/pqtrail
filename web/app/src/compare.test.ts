import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { acceptanceView } from "./accept";
import type { AssetItem, FindingItem } from "./api";
import { assetMatches, findingMatches, laneMatches, listsMatch, missingAssets, missingFindings, packageRows } from "./compare";
import type { VerifyOk } from "./verify";

const here = dirname(fileURLToPath(import.meta.url));
const f4 = readFileSync(join(here, "../../../demo/wasm-verify/f4-package.json"), "utf8");
const md5Print = "sha256:a2e43cc601fdb581e1558b97ef0a923139eb57133905689bd7efa10f2dd8b666";
const certPrint = "sha256:0cb9ae2d3984d47d885f98af770c37db6077a44b8e7374b834993c61276e894e";

// Rows as the API returns them for the F4 package.
const md5: AssetItem = {
  id: "asset-md5",
  stableId: "crypto:4aa5e170819a6cfb",
  name: "MD5",
  primitive: "hash",
  source: "jsts",
  resolution: "resolved",
  occurrences: [
    {
      location: "src/hash.js",
      line: 2,
      snippetDigest: "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312",
    },
  ],
};
const cert: AssetItem = {
  id: "asset-cert",
  stableId: "crypto:28e44685abbdd4f9",
  name: "X.509 ECDSA-SHA-256",
  primitive: "certificate",
  source: "keyfile",
  resolution: "resolved",
  occurrences: [{ location: "server.crt", line: 1, snippetDigest: "" }],
};
const p256: AssetItem = { ...cert, id: "asset-p256", stableId: "crypto:417cb67e7dca9e99", name: "ECDSA-P-256", primitive: "signature" };
const ecdsa: AssetItem = { ...p256, id: "asset-ecdsa", stableId: "crypto:d5639b7cbdf15c7f", name: "ECDSA-SHA-256" };
const assets = [md5, cert, p256, ecdsa];
const md5Finding: FindingItem = {
  id: "f1",
  fingerprint: md5Print,
  ruleId: "TR02102-1-MD5",
  assetId: md5.id,
  severity: "critical",
  deadline: "",
  status: "accepted",
};
const certFinding: FindingItem = {
  id: "f2",
  fingerprint: certPrint,
  ruleId: "TR02102-1-CLASSIC-SIG",
  assetId: cert.id,
  severity: "low",
  deadline: "2035-12-31",
  status: "open",
};

describe("API rows against the verified package", () => {
  const rows = packageRows(f4);

  it("accepts the rows the API returns for the F4 package", () => {
    for (const a of assets) expect(assetMatches(rows, a, assets), a.name).toBe(true);
    expect(findingMatches(rows, md5Finding, assets, [])).toBe(true);
    expect(findingMatches(rows, certFinding, assets, [])).toBe(true);
  });

  it("does not label a row valid when the fingerprint matches and the severity differs", () => {
    const row = { ...md5Finding, severity: "low" };
    expect(findingMatches(rows, row, assets, [])).toBe(false);
    expect(acceptanceView(row, accepted(), true, findingMatches(rows, row, assets, [])).browser).toBe("unverified");
    expect(acceptanceView(md5Finding, accepted(), true, findingMatches(rows, md5Finding, assets, [])).browser).toBe("valid");
  });

  it("does not match a row whose date, rule, fingerprint or asset differs", () => {
    expect(findingMatches(rows, { ...md5Finding, deadline: "2035-12-31" }, assets, [])).toBe(false);
    expect(findingMatches(rows, { ...md5Finding, ruleId: "TR02102-1-EC-PARAMS" }, assets, [])).toBe(false);
    expect(findingMatches(rows, { ...certFinding, fingerprint: md5Print }, assets, [])).toBe(false);
    expect(findingMatches(rows, { ...md5Finding, assetId: cert.id }, assets, [])).toBe(false);
    expect(findingMatches(rows, { ...md5Finding, assetId: "unknown" }, assets, [])).toBe(false);
  });

  it("does not match a finding whose asset row was changed", () => {
    const moved = { ...md5, occurrences: [{ ...md5.occurrences[0], location: "src/other.js" }] };
    expect(findingMatches(rows, md5Finding, [moved], [])).toBe(false);
  });

  it("does not match a changed or unknown asset", () => {
    expect(assetMatches(rows, { ...md5, name: "SHA-256" }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, { ...md5, primitive: "signature" }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, { ...md5, source: "tls" }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, { ...md5, resolution: "unresolved" }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, { ...md5, occurrences: [] }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, { ...md5, stableId: "crypto:0000000000000000" }, assets.slice(1))).toBe(false);
    expect(assetMatches(rows, undefined, assets)).toBe(false);
  });

  it("matches nothing without a verified package", () => {
    expect(assetMatches(null, md5, assets)).toBe(false);
    expect(findingMatches(null, md5Finding, assets, [])).toBe(false);
    expect(laneMatches(null, md5, [md5Finding], assets)).toBe(false);
    expect(listsMatch(null, [], [])).toBe(false);
    expect(missingFindings(null, assets, [])).toBe(0);
    expect(packageRows("{}")).toBeNull();
  });

  it("counts package findings the API list leaves out", () => {
    // Four F4 findings carry no fingerprint, so the server does not list them.
    expect(missingFindings(rows, assets, [md5Finding, certFinding])).toBe(4);
    expect(missingFindings(rows, assets, [certFinding])).toBe(5);
    expect(listsMatch(rows, assets, [md5Finding, certFinding])).toBe(false);
  });

  it("does not match a timeline lane whose package findings are missing", () => {
    expect(laneMatches(rows, md5, [md5Finding], assets)).toBe(true);
    expect(laneMatches(rows, md5, [], assets)).toBe(false);
    expect(laneMatches(rows, md5, [md5Finding, { ...md5Finding, id: "f9", severity: "low" }], assets)).toBe(false);
    expect(laneMatches(rows, p256, [], assets)).toBe(false);
  });

  it("counts package assets the API list leaves out or changes", () => {
    expect(missingAssets(rows, assets)).toBe(0);
    expect(missingAssets(rows, [md5, cert])).toBe(2);
    expect(missingAssets(rows, [{ ...md5, name: "SHA-256" }, cert, p256, ecdsa])).toBe(1);
    expect(missingAssets(null, [])).toBe(0);
  });

  it("matches no copy of a repeated asset or finding", () => {
    const again = [...assets, { ...md5, id: "asset-again" }];
    expect(assetMatches(rows, md5, again)).toBe(false);
    expect(assetMatches(rows, cert, again)).toBe(true);
    const twice = [md5Finding, { ...md5Finding, id: "f9" }, certFinding];
    expect(findingMatches(rows, md5Finding, assets, twice)).toBe(false);
    expect(findingMatches(rows, certFinding, assets, twice)).toBe(true);
  });

  it("matches complete lists only when no row is missing, added or changed", () => {
    const small = packageRows(withStampedFindings(f4));
    const both = [md5Finding, certFinding];
    expect(listsMatch(small, assets, both)).toBe(true);
    expect(listsMatch(small, assets, [md5Finding])).toBe(false);
    expect(listsMatch(small, assets, [...both, { ...certFinding, id: "f9", assetId: "unknown" }])).toBe(false);
    expect(listsMatch(small, [md5, cert], both)).toBe(false);
    expect(listsMatch(small, [{ ...md5, name: "SHA-256" }, cert, p256, ecdsa], both)).toBe(false);
  });

  it("reads findings from every evaluation result", () => {
    const text = editEvaluation(f4, (ev) => {
      const [first] = ev.results;
      ev.results = [{ ...first, findings: first.findings.slice(1) }, { ...first, findings: first.findings.slice(0, 1) }];
    });
    expect(findingMatches(packageRows(text), md5Finding, assets, [])).toBe(true);
  });
});

type Evaluation = { results: { findings: { ruleId: string; assetRef: string }[] }[] };

function editEvaluation(text: string, edit: (ev: Evaluation) => void): string {
  const pkg = JSON.parse(text);
  const bundle = JSON.parse(pkg.bundle);
  const ev = JSON.parse(Buffer.from(bundle.artifacts.evaluation, "base64").toString("utf8")) as Evaluation;
  edit(ev);
  bundle.artifacts.evaluation = Buffer.from(JSON.stringify(ev), "utf8").toString("base64");
  pkg.bundle = JSON.stringify(bundle);
  return JSON.stringify(pkg);
}

function withStampedFindings(text: string): string {
  return editEvaluation(text, (ev) => {
    ev.results[0].findings = ev.results[0].findings.filter((f) => f.assetRef === md5.stableId || f.assetRef === cert.stableId);
  });
}

function accepted(): VerifyOk {
  return {
    ok: true,
    legacy: false,
    time: "",
    cbom: "",
    result: "",
    report: "",
    decisions: 1,
    statements: 3,
    decisionResults: [{ id: "sha256:r", kind: "risk-acceptance", fingerprint: md5Print, valid: true, reason: "" }],
    checks: [],
    inclusion: [],
    witnesses: [],
    warnings: [],
  };
}
