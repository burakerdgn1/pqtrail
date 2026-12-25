import type { AssetItem, FindingItem } from "./api";
import type { CBOMDoc } from "./graph";
import { cbomFromPackage, findingsFromPackage } from "./package";

/**
 * Rows the API should return for one package, as comparison keys by bom-ref.
 * The key fields follow internal/store/inventory.go and read.go. A null asset
 * key is a repeated bom-ref: it matches nothing.
 */
export type PackageRows = { assets: Map<string, string | null>; findings: Map<string, Set<string>> };

type Component = NonNullable<CBOMDoc["components"]>[number] & {
  properties?: { name?: string; value?: string }[];
  cryptoProperties?: { assetType?: string; algorithmProperties?: { primitive?: string } };
  evidence?: { occurrences?: { location?: string; line?: number; additionalContext?: string }[] };
};

const FINGERPRINT = "pqtrail:findingFingerprint";

/** Call this only with the text of a verified package. Null when it cannot be read. */
export function packageRows(text: string): PackageRows | null {
  try {
    const components = (cbomFromPackage(text).components ?? []) as Component[];
    const assets: PackageRows["assets"] = new Map();
    const stamps = new Map<string, Component>();
    for (const c of components) {
      const ref = c["bom-ref"] ?? "";
      if (c.type !== "cryptographic-asset" || !ref) continue;
      assets.set(ref, assets.has(ref) ? null : componentKey(c));
      stamps.set(ref, c);
    }
    const findings: PackageRows["findings"] = new Map();
    for (const f of findingsFromPackage(text)) {
      const keys = findings.get(f.assetRef) ?? new Set();
      keys.add(findingKey(f.ruleId, f.severity, f.deadline, fingerprintOf(stamps.get(f.assetRef), f.ruleId)));
      findings.set(f.assetRef, keys);
    }
    return { assets, findings };
  } catch {
    return null;
  }
}

/** all is the API list the row is in: no copy of a repeated row matches. */
export function assetMatches(rows: PackageRows | null, asset: AssetItem | undefined, all: AssetItem[]): boolean {
  if (!rows || !asset) return false;
  if (all.filter((a) => a.id === asset.id || a.stableId === asset.stableId).length > 1) return false;
  return rows.assets.get(asset.stableId) === apiAssetKey(asset);
}

/** The row shows its asset's name and locations, so the asset has to match too. */
export function findingMatches(rows: PackageRows | null, finding: FindingItem, assets: AssetItem[], all: FindingItem[]): boolean {
  const asset = assets.find((a) => a.id === finding.assetId);
  if (!rows || !asset || !assetMatches(rows, asset, assets)) return false;
  const copies = all.filter(
    (f) => f.id === finding.id || (f.assetId === finding.assetId && f.ruleId === finding.ruleId && f.fingerprint === finding.fingerprint),
  );
  if (copies.length > 1) return false;
  return rows.findings.get(asset.stableId)?.has(apiKey(finding)) ?? false;
}

/** One asset with exactly the findings the package has for it. */
export function laneMatches(rows: PackageRows | null, asset: AssetItem, findings: FindingItem[], assets: AssetItem[]): boolean {
  if (!rows || !assetMatches(rows, asset, assets)) return false;
  const want = rows.findings.get(asset.stableId) ?? new Set();
  return findings.length === want.size && new Set(findings.map(apiKey)).size === want.size && findings.every((f) => want.has(apiKey(f)));
}

/** Both lists hold every package row and nothing else. */
export function listsMatch(rows: PackageRows | null, assets: AssetItem[], findings: FindingItem[]): boolean {
  if (!rows) return false;
  return (
    assets.every((a) => laneMatches(rows, a, findings.filter((f) => f.assetId === a.id), assets)) &&
    findings.every((f) => assets.some((a) => a.id === f.assetId)) &&
    missingAssets(rows, assets) === 0 &&
    missingFindings(rows, assets, findings) === 0
  );
}

/** Package assets that no API row shows unchanged. */
export function missingAssets(rows: PackageRows | null, assets: AssetItem[]): number {
  if (!rows) return 0;
  const shown = new Map(assets.map((a) => [a.stableId, apiAssetKey(a)]));
  return [...rows.assets].filter(([ref, key]) => shown.get(ref) !== key).length;
}

/** Package findings that no API row shows unchanged. */
export function missingFindings(rows: PackageRows | null, assets: AssetItem[], findings: FindingItem[]): number {
  if (!rows) return 0;
  const refById = new Map(assets.map((a) => [a.id, a.stableId]));
  const shown = new Set(findings.map((f) => refById.get(f.assetId) + " " + apiKey(f)));
  let missing = 0;
  for (const [ref, keys] of rows.findings) {
    for (const key of keys) {
      if (!shown.has(ref + " " + key)) missing += 1;
    }
  }
  return missing;
}

function apiAssetKey(a: AssetItem): string {
  const occurrences = a.occurrences.map((o) => [o.location, o.line, o.snippetDigest]);
  return assetKey(a.name, a.primitive, a.source, a.resolution, occurrences);
}

function apiKey(f: FindingItem): string {
  return findingKey(f.ruleId, f.severity, f.deadline, f.fingerprint);
}

function findingKey(ruleId: string, severity: string, deadline: string, fingerprint: string | null): string {
  return JSON.stringify([ruleId, severity, deadline, fingerprint]);
}

function assetKey(name: string, primitive: string, source: string, resolution: string, occurrences: unknown[]): string {
  return JSON.stringify([name, primitive, source, resolution, occurrences]);
}

function componentKey(c: Component): string {
  const occurrences = (c.evidence?.occurrences ?? []).map((o) => [
    o.location ?? "",
    o.line ?? 0,
    /pqtrail:snippet=(sha256:[0-9a-f]{64})(?: |$)/.exec(o.additionalContext ?? "")?.[1] ?? "",
  ]);
  return assetKey(
    c.name ?? "",
    c.cryptoProperties?.algorithmProperties?.primitive || c.cryptoProperties?.assetType || "",
    prop(c, "pqtrail:source"),
    prop(c, "pqtrail:resolution") || "unresolved",
    occurrences,
  );
}

function prop(c: Component, name: string): string {
  return c.properties?.find((p) => p.name === name)?.value ?? "";
}

/** The fingerprint the scan stamped for this rule. Null, which matches no API row, without exactly one. */
function fingerprintOf(c: Component | undefined, ruleId: string): string | null {
  const found = new Set(
    (c?.properties ?? [])
      .filter((p) => p.name === FINGERPRINT && p.value?.startsWith(ruleId + " "))
      .map((p) => p.value!.slice(ruleId.length + 1)),
  );
  return found.size === 1 ? [...found][0] : null;
}
