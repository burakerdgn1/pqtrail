import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { AssetItem, FindingItem } from "./api";
import { DecisionCard, Findings, Inventory, Overview } from "./App";
import type { EvidenceState } from "./evidence";
import type { PackageDecision } from "./package";
import { EvidenceSeal } from "./Seal";
import { StateProvider } from "./state";
import { Timeline } from "./Timeline";
import type { DecisionResult, VerifyOk, VerifyResult } from "./verify";
import { VerifyScreen } from "./VerifyScreen";

// App.tsx builds its router when it loads, and a hash history needs a window.
vi.mock("@tanstack/react-router", async (original) => {
  const mod = await original<typeof import("@tanstack/react-router")>();
  return { ...mod, createHashHistory: () => mod.createMemoryHistory() };
});

const here = dirname(fileURLToPath(import.meta.url));
const f4 = readFileSync(join(here, "../../../demo/wasm-verify/f4-package.json"), "utf8");
const revocation = "revocation not checked: no log";
const history = "consumption history not checked: no log";
const consumed = "consumed: action already applied";
const unmatched = "unmatched: finding not in this scan";
const md5Print = "sha256:a2e43cc601fdb581e1558b97ef0a923139eb57133905689bd7efa10f2dd8b666";
const certPrint = "sha256:0cb9ae2d3984d47d885f98af770c37db6077a44b8e7374b834993c61276e894e";
const md5Snippet = "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312";

const md5 = asset("md5", "crypto:4aa5e170819a6cfb", "MD5", "hash", "jsts", ["src/hash.js", 2, md5Snippet]);
const cert = asset("cert", "crypto:28e44685abbdd4f9", "X.509 ECDSA-SHA-256", "certificate", "keyfile", ["server.crt", 1, ""]);
const p256 = asset("p256", "crypto:417cb67e7dca9e99", "ECDSA-P-256", "signature", "keyfile", ["server.crt", 1, ""]);
const ecdsa = asset("ecdsa", "crypto:d5639b7cbdf15c7f", "ECDSA-SHA-256", "signature", "keyfile", ["server.crt", 1, ""]);
const assets = [md5, cert, p256, ecdsa];
const md5Finding: FindingItem = {
  id: "f1", fingerprint: md5Print, ruleId: "TR02102-1-MD5", assetId: "md5", severity: "critical", deadline: "", status: "accepted",
};
const certFinding: FindingItem = {
  id: "f2", fingerprint: certPrint, ruleId: "TR02102-1-CLASSIC-SIG", assetId: "cert", severity: "low", deadline: "2035-12-31", status: "resolved",
};
const findings = [md5Finding, certFinding];
/** F4 with only the findings the API can list, so both lists can be complete. */
const listed = onlyStampedFindings(f4);

describe("the seal", () => {
  it("shows the verifier warnings in the full and the compact form", () => {
    for (const compact of [false, true]) {
      const seal = (lang: "en" | "de", warnings: string[]) =>
        renderToStaticMarkup(createElement(EvidenceSeal, { lang, compact, verified: result({ warnings }) }));
      expect(seal("en", [revocation])).toContain("Verified in this browser");
      expect(seal("en", [revocation])).toContain("Revocations not checked");
      expect(seal("de", [revocation])).toContain("Widerrufe nicht geprüft");
      expect(seal("en", [revocation, history])).toContain("Revocations not checked · Earlier uses not checked");
      expect(seal("de", [history])).toContain("Frühere Verwendungen nicht geprüft");
      expect(seal("en", ["legacy consumption without useID"])).toContain("Use of the approval has no id");
      expect(seal("de", ["consumption repeated in the package: 2 records count once"])).toContain("Verwendung 2-mal im Paket");
      expect(seal("en", ["something new"])).toContain("something new");
      expect(seal("en", [])).not.toContain("Revocations not checked");
    }
  });
});

describe("Evidence", () => {
  it("explains the warnings", () => {
    const html = render(VerifyScreen, f4, result(), {}, { evidenceError: false });
    expect(html).toContain("A later revocation would not show here.");
  });

  it("shows the note of a decision that accepts nothing in its row", () => {
    const row = (partial: Partial<DecisionResult>) => {
      const html = render(VerifyScreen, f4, noted(partial), {}, { evidenceError: false });
      const rows = html.match(/<p><span class="status status-(?:(?!<\/p>).)*<\/p>/g) ?? [];
      expect(rows).toHaveLength(1);
      return rows[0];
    };
    expect(row({ kind: "action", fingerprint: "", note: consumed })).toMatch(/> action — consumed: action already applied<\/p>$/);
    expect(row({ note: unmatched })).toMatch(/> risk-acceptance — unmatched: finding not in this scan<\/p>$/);
    expect(row({})).toMatch(/> risk-acceptance<\/p>$/);
  });
});

describe("Findings", () => {
  it("puts no server label on rows that equal the verified package", () => {
    const html = render(Findings, f4, result());
    expect(labels(html)).toBe(0);
    expect(html).toContain("Browser: valid");
    // Four F4 findings carry no fingerprint, so the server does not list them.
    expect(html).toMatch(/Findings in the verified package that the server list does not show unchanged: <span class="n-inline">4</);
  });

  it("shows the warning next to Browser: valid in the row and in the detail", () => {
    const html = render(Findings, f4, result());
    expect(html.match(/Browser: valid · Revocations not checked/g)).toHaveLength(2);
    expect(render(Findings, f4, result({ warnings: [] }))).not.toContain("Revocations not checked");
  });

  it("does not call a finding accepted by an unmatched decision", () => {
    const html = render(Findings, f4, noted({ note: unmatched }));
    expect(html.match(/Browser: unmatched: finding not in this scan · Revocations not checked/g)).toHaveLength(2);
    expect(html).not.toContain("Browser: valid");
  });

  it("labels a changed row in the table and in the detail", () => {
    const html = render(Findings, f4, result(), { findings: [{ ...md5Finding, severity: "low" }, certFinding] });
    expect(labels(html)).toBe(2);
    expect(html).not.toContain("Browser: valid");
  });

  it("labels every row when the package is not verified", () => {
    expect(labels(render(Findings, f4, null))).toBe(3);
    expect(labels(render(Findings, f4, { ok: false, code: "x", error: "x" }))).toBe(3);
  });

  it("marks the status in the detail as the server's", () => {
    const html = render(Findings, f4, result(), { findings: [certFinding] });
    expect(html.match(/Server status: Resolved/g)).toHaveLength(2);
    expect(html).not.toMatch(/>Status: /);
  });

  it("labels both copies of a repeated row", () => {
    const html = render(Findings, f4, result(), { findings: [md5Finding, { ...md5Finding, id: "f9" }] });
    expect(labels(html)).toBe(3);
    expect(html).not.toContain("Browser: valid");
  });
});

describe("Decisions", () => {
  const row: PackageDecision = {
    id: "sha256:r", kind: "risk-acceptance", fingerprint: md5Print, requester: "ada", issued: "2026-12-18", expires: "2027-01-17", reason: "demo", severity: "critical", approvals: [],
  };

  it("shows the warning next to Browser: valid", () => {
    expect(render(DecisionCard, f4, result(), {}, { row })).toContain("Browser: valid · Revocations not checked");
  });

  it("shows the note in place of Browser: valid", () => {
    const action = { ...row, kind: "action", fingerprint: "" };
    const used = render(DecisionCard, f4, noted({ kind: "action", fingerprint: "", note: consumed }), {}, { row: action });
    expect(used).toContain("Browser: consumed: action already applied · Revocations not checked");
    expect(used).not.toContain("Browser: valid");
    const absent = render(DecisionCard, f4, noted({ note: unmatched }), {}, { row });
    expect(absent).toContain("Browser: unmatched: finding not in this scan · Revocations not checked");
    expect(absent).not.toContain("Browser: valid");
    const plain = render(DecisionCard, f4, noted({}), {}, { row });
    expect(plain).toContain("Browser: valid");
    expect(plain).not.toMatch(/consumed:|unmatched:/);
  });

  it("shows the reason next to Browser: invalid", () => {
    const [decision] = result().decisionResults;
    const invalid = result({ decisionResults: [{ ...decision, valid: false, reason: "revoked in log" }] });
    const html = render(DecisionCard, f4, invalid, {}, { row });
    expect(html).toMatch(/Browser: invalid — The decision is invalid because the transparency log contains its revocation\./);
  });
});

describe("Inventory", () => {
  it("puts no server label on rows that equal the verified package", () => {
    const html = render(Inventory, f4, result());
    expect(labels(html)).toBe(0);
    expect(html).not.toContain("does not show unchanged");
  });

  it("labels a changed row in the table and in the detail", () => {
    // ECDSA-P-256 sorts first, so the detail shows it.
    const html = render(Inventory, f4, result(), { assets: [md5, cert, { ...p256, source: "tls" }, ecdsa] });
    expect(labels(html)).toBe(2);
  });

  it("labels a CBOM digest that is not the verified one", () => {
    expect(labels(render(Inventory, f4, result({ cbom: "sha256:other" })))).toBe(1);
  });

  it("counts package assets the API leaves out", () => {
    const html = render(Inventory, f4, result(), { assets: [md5, cert] });
    expect(html).toMatch(/Assets in the verified package that the server list does not show unchanged: <span class="n-inline">2</);
  });

  it("labels both copies of a repeated asset", () => {
    const html = render(Inventory, f4, result(), { assets: [...assets, { ...md5, id: "md5-again" }] });
    expect(labels(html)).toBe(2);
  });
});

describe("Overview", () => {
  it("puts no server label on counts from complete lists", () => {
    expect(labels(render(Overview, listed, result()))).toBe(0);
  });

  it("labels the three count blocks when a list differs", () => {
    expect(labels(render(Overview, listed, result(), { findings: [md5Finding] }))).toBe(3);
    expect(labels(render(Overview, listed, null))).toBe(4);
  });
});

describe("Timeline", () => {
  const props = { assets, findings, pending: false, error: false };

  it("says verified when both lists equal the verified package", () => {
    const html = render(Timeline, listed, result(), {}, props);
    expect(html).toMatch(/Timeline source: Verified in this browser · Revocations not checked/);
    expect(labels(html)).toBe(0);
  });

  it("does not say verified when a lane differs, and labels that lane", () => {
    const changed = [{ ...md5Finding, deadline: "2035-12-31" }, certFinding];
    const html = render(Timeline, listed, result(), {}, { ...props, findings: changed });
    expect(html).toMatch(/Timeline source: server data, not verified/);
    expect(labels(html)).toBe(1);
  });
});

type Lists = { assets?: AssetItem[]; findings?: FindingItem[] };

function render(screen: ComponentType<never>, text: string, verified: VerifyResult | null, lists: Lists = {}, props = {}): string {
  const at = { projectId: "a", scanId: "s1", digest: "sha256:d" };
  const initialEvidence: EvidenceState = { screen: { ...at, text }, record: verified && { ...at, result: verified } };
  const client = new QueryClient();
  client.setQueryData(["projects"], [{ id: "a", name: "demo" }]);
  client.setQueryData(["scans", "a"], [{ id: "s1", commit: "c", cbomDigest: "sha256:cbom", scannedAt: "2026-12-18T22:42:52Z" }]);
  client.setQueryData(["assets", "a"], lists.assets ?? assets);
  client.setQueryData(["findings", "a"], lists.findings ?? findings);
  client.setQueryData(["history", "a"], []);
  client.setQueryData(["evidence", "s1"], text);
  const child = createElement(screen as ComponentType<object>, props);
  const app = createElement(StateProvider, { initialEvidence, children: child });
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, app));
}

function labels(html: string): number {
  return html.split('class="server-data"').length - 1;
}

function result(partial: Partial<VerifyOk> = {}): VerifyOk {
  return {
    ok: true,
    legacy: false,
    time: "2026-12-18T22:42:52Z",
    cbom: "sha256:cbom",
    result: "",
    report: "",
    decisions: 1,
    statements: 3,
    decisionResults: [{ id: "sha256:r", kind: "risk-acceptance", fingerprint: md5Print, valid: true, reason: "" }],
    checks: ["ed25519", "ml-dsa-65", "merkle-inclusion", "checkpoint", "witness-time", "trust-chain", "decision-validity"].map(
      (name) => ({ name, result: "passed", keyId: "k", code: "" }),
    ),
    inclusion: [],
    witnesses: [],
    warnings: [revocation],
    ...partial,
  };
}

function noted(partial: Partial<DecisionResult>): VerifyOk {
  return result({ decisionResults: [{ ...result().decisionResults[0], ...partial }] });
}

function asset(id: string, stableId: string, name: string, primitive: string, source: string, at: [string, number, string]): AssetItem {
  const [location, line, snippetDigest] = at;
  return { id, stableId, name, primitive, source, resolution: "resolved", occurrences: [{ location, line, snippetDigest }] };
}

function onlyStampedFindings(text: string): string {
  const pkg = JSON.parse(text);
  const bundle = JSON.parse(pkg.bundle);
  const ev = JSON.parse(Buffer.from(bundle.artifacts.evaluation, "base64").toString("utf8"));
  ev.results[0].findings = ev.results[0].findings.filter((f: { assetRef: string }) => [md5.stableId, cert.stableId].includes(f.assetRef));
  bundle.artifacts.evaluation = Buffer.from(JSON.stringify(ev), "utf8").toString("base64");
  return JSON.stringify({ ...pkg, bundle: JSON.stringify(bundle) });
}
