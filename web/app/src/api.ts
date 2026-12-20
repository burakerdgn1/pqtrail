import { memoryToken } from "./auth";

export type Project = { id: string; name: string };
export type ScanItem = { id: string; commit: string; cbomDigest: string; scannedAt: string };
export type Occurrence = { location: string; line: number; snippetDigest: string };
export type AssetItem = {
  id: string;
  stableId: string;
  name: string;
  primitive: string;
  source: string;
  resolution: string;
  occurrences: Occurrence[];
};
export type FindingItem = {
  id: string;
  fingerprint: string;
  ruleId: string;
  assetId: string;
  severity: string;
  deadline: string;
  status: string;
};
export type HistoryItem = { id: string; fingerprint: string; ruleId: string; change: string };

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function getJSON<T>(path: string): Promise<T> {
  const token = memoryToken();
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = "Bearer " + token;
  }
  const res = await fetch(path, { headers });
  if (!res.ok) {
    throw new ApiError(res.status, path + " " + res.status);
  }
  return (await res.json()) as T;
}

async function pageAll<T>(path: string): Promise<T[]> {
  const items: T[] = [];
  let cursor = "";
  for (;;) {
    const url = cursor ? path + "?cursor=" + encodeURIComponent(cursor) : path;
    const page = await getJSON<{ items: T[]; nextCursor: string | null }>(url);
    items.push(...page.items);
    if (!page.nextCursor) {
      return items;
    }
    cursor = page.nextCursor;
  }
}

export function listProjects(): Promise<Project[]> {
  return getJSON<{ items: Project[] }>("/v1/projects").then((p) => p.items);
}

export function listScans(projectID: string): Promise<ScanItem[]> {
  return pageAll<ScanItem>("/v1/projects/" + encodeURIComponent(projectID) + "/scans");
}

export function listAssets(projectID: string): Promise<AssetItem[]> {
  return pageAll<AssetItem>("/v1/projects/" + encodeURIComponent(projectID) + "/assets");
}

export function listFindings(projectID: string): Promise<FindingItem[]> {
  return pageAll<FindingItem>("/v1/projects/" + encodeURIComponent(projectID) + "/findings");
}

export function listHistory(projectID: string): Promise<HistoryItem[]> {
  return pageAll<HistoryItem>("/v1/projects/" + encodeURIComponent(projectID) + "/history");
}

export function getEvidencePackage(scanID: string): Promise<string> {
  return getJSON<{ package: string }>("/v1/scans/" + encodeURIComponent(scanID) + "/evidence-package").then(
    (p) => p.package,
  );
}
