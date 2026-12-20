import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  getEvidencePackage,
  listAssets,
  listFindings,
  listHistory,
  listProjects,
  listScans,
} from "./api";

const here = dirname(fileURLToPath(import.meta.url));
const yaml = readFileSync(join(here, "../../../api/openapi.yaml"), "utf8");

function pathBlock(path: string): string {
  const marker = "  " + path + ":";
  const start = yaml.indexOf(marker);
  expect(start, path + " missing from openapi.yaml").toBeGreaterThanOrEqual(0);
  const rest = yaml.slice(start + marker.length);
  const next = rest.search(/\n  \/[^\n]+:/);
  return next === -1 ? rest : rest.slice(0, next);
}

function schemaBlock(name: string): string {
  const marker = "    " + name + ":";
  const start = yaml.indexOf(marker);
  expect(start, name + " missing from openapi.yaml").toBeGreaterThanOrEqual(0);
  const rest = yaml.slice(start + marker.length);
  const next = rest.search(/\n    [A-Z][A-Za-z0-9]+:/);
  return next === -1 ? rest : rest.slice(0, next);
}

function requiredFields(block: string): string[] {
  const match = block.match(/required:\n((?:        - .+\n)+)/);
  expect(match, "required list missing").toBeTruthy();
  return [...(match?.[1] ?? "").matchAll(/- ([A-Za-z0-9]+)/g)].map((m) => m[1]);
}

describe("api contract", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists every path the handwritten client calls", () => {
    expect(pathBlock("/v1/projects")).toMatch(/\n    get:/);
    expect(pathBlock("/v1/projects/{projectID}/scans")).toMatch(/\n    get:/);
    expect(pathBlock("/v1/projects/{projectID}/assets")).toMatch(/\n    get:/);
    expect(pathBlock("/v1/projects/{projectID}/findings")).toMatch(/\n    get:/);
    expect(pathBlock("/v1/projects/{projectID}/history")).toMatch(/\n    get:/);
    expect(pathBlock("/v1/scans/{scanID}/evidence-package")).toMatch(/\n    get:/);
  });

  it("calls the OpenAPI paths from the handwritten client functions", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (input: string) => {
      seen.push(String(input));
      const path = String(input);
      if (path.includes("/evidence-package")) {
        return { ok: true, json: async () => ({ package: "{}" }) };
      }
      if (path === "/v1/projects") {
        return { ok: true, json: async () => ({ items: [{ id: "p", name: "demo" }] }) };
      }
      return { ok: true, json: async () => ({ items: [], nextCursor: null }) };
    });
    await listProjects();
    await listScans("p");
    await listAssets("p");
    await listFindings("p");
    await listHistory("p");
    await getEvidencePackage("scan-1");
    expect(seen).toEqual([
      "/v1/projects",
      "/v1/projects/p/scans",
      "/v1/projects/p/assets",
      "/v1/projects/p/findings",
      "/v1/projects/p/history",
      "/v1/scans/scan-1/evidence-package",
    ]);
    for (const path of [
      "/v1/projects",
      "/v1/projects/{projectID}/scans",
      "/v1/projects/{projectID}/assets",
      "/v1/projects/{projectID}/findings",
      "/v1/projects/{projectID}/history",
      "/v1/scans/{scanID}/evidence-package",
    ]) {
      expect(pathBlock(path)).toMatch(/\n    get:/);
    }
  });

  it("keeps the response fields the client types require", () => {
    expect(requiredFields(schemaBlock("Project"))).toEqual(expect.arrayContaining(["id", "name"]));
    expect(requiredFields(schemaBlock("ScanItem"))).toEqual(
      expect.arrayContaining(["id", "commit", "cbomDigest", "scannedAt"]),
    );
    expect(requiredFields(schemaBlock("AssetItem"))).toEqual(
      expect.arrayContaining(["id", "stableId", "name", "primitive", "source", "resolution", "occurrences"]),
    );
    expect(requiredFields(schemaBlock("FindingItem"))).toEqual(
      expect.arrayContaining(["id", "fingerprint", "ruleId", "assetId", "severity", "deadline", "status"]),
    );
    expect(requiredFields(schemaBlock("HistoryItem"))).toEqual(
      expect.arrayContaining(["id", "fingerprint", "ruleId", "change"]),
    );
    expect(requiredFields(schemaBlock("EvidencePackage"))).toEqual(expect.arrayContaining(["package"]));
  });

  it("allows the viewer or auditor role to read the evidence package", () => {
    const block = pathBlock("/v1/scans/{scanID}/evidence-package");
    expect(block.toLowerCase()).toContain("viewer");
    expect(block.toLowerCase()).toContain("auditor");
  });
});
