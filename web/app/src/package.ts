import type { CBOMDoc } from "./graph";

export const MAX_PACKAGE_BYTES = 32 << 20;

export type PackageDecision = {
  id: string;
  kind: string;
  fingerprint: string;
  requester: string;
  issued: string;
  expires: string;
  reason: string;
  severity: string;
  approvals: string[];
};

type Envelope = { payload?: string; payloadType?: string };

type Statement = {
  predicateType?: string;
  predicate?: {
    kind?: string;
    fingerprint?: string;
    requester?: { id?: string };
    issued?: string;
    expires?: string;
    reason?: string;
    severity?: string;
    requestDigest?: string;
    approver?: { id?: string };
    actionType?: string;
    target?: string;
  };
};

export function packageByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function parsePackage(text: string): {
  bundle: { artifacts?: Record<string, string>; entries?: { name: string }[] };
  decisions: string[];
  trust: string[];
} {
  if (packageByteLength(text) > MAX_PACKAGE_BYTES) {
    throw new Error("package exceeds size limit");
  }
  let doc: {
    version?: unknown;
    bundle?: unknown;
    decisions?: unknown;
    trust?: unknown;
  };
  try {
    doc = JSON.parse(text) as typeof doc;
  } catch {
    throw new Error("package JSON is truncated or invalid");
  }
  if (!doc || typeof doc !== "object" || doc.version !== "pqtrail-package/v0.1") {
    throw new Error("package version is missing or unsupported");
  }
  if (typeof doc.bundle !== "string" || !doc.bundle) {
    throw new Error("package missing bundle");
  }
  if (doc.decisions !== undefined && !isStringArray(doc.decisions)) {
    throw new Error("package decisions are not a string list");
  }
  if (doc.trust !== undefined && !isStringArray(doc.trust)) {
    throw new Error("package trust is not a string list");
  }
  let bundle: { artifacts?: Record<string, string>; entries?: { name: string }[] };
  try {
    bundle = JSON.parse(doc.bundle) as typeof bundle;
  } catch {
    throw new Error("package bundle JSON is truncated or invalid");
  }
  if (!bundle || typeof bundle !== "object") {
    throw new Error("package missing bundle");
  }
  const decisions = Array.isArray(doc.decisions) ? doc.decisions : [];
  const trust = Array.isArray(doc.trust) ? doc.trust : [];
  return { bundle, decisions, trust };
}

/**
 * True when the bundle checkpoint has a signature line under a name other than
 * the log's. This only picks the demo keys to try; the verifier checks the line.
 */
export function packageHasWitness(text: string): boolean {
  try {
    const { checkpoint } = parsePackage(text).bundle as { checkpoint?: unknown };
    if (typeof checkpoint !== "string") return false;
    const [origin, ...lines] = checkpoint.split("\n");
    return lines.some((line) => line.startsWith("— ") && !line.startsWith("— " + origin + " "));
  } catch {
    return false;
  }
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

export function cbomFromPackage(text: string): CBOMDoc {
  const pkg = parsePackage(text);
  const raw = pkg.bundle.artifacts?.cbom;
  if (!raw) {
    throw new Error("package missing cbom");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeB64(raw));
  } catch {
    throw new Error("package cbom JSON is truncated or invalid");
  }
  return parseCBOM(parsed);
}

function parseCBOM(value: unknown): CBOMDoc {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("package cbom is not an object");
  }
  const doc = value as Record<string, unknown>;
  if (!Array.isArray(doc.components)) {
    throw new Error("package cbom components are not a list");
  }
  if (doc.components !== undefined) {
    for (const item of doc.components) {
      if (!item || typeof item !== "object") {
        throw new Error("package cbom component is not an object");
      }
      const row = item as Record<string, unknown>;
      if (row["bom-ref"] !== undefined && typeof row["bom-ref"] !== "string") {
        throw new Error("package cbom component bom-ref is not a string");
      }
      if (row.name !== undefined && typeof row.name !== "string") {
        throw new Error("package cbom component name is not a string");
      }
      if (row.type !== undefined && typeof row.type !== "string") {
        throw new Error("package cbom component type is not a string");
      }
    }
  }
  if (doc.dependencies !== undefined) {
    if (!Array.isArray(doc.dependencies)) {
      throw new Error("package cbom dependencies are not a list");
    }
    for (const item of doc.dependencies) {
      if (!item || typeof item !== "object") {
        throw new Error("package cbom dependency is not an object");
      }
      const row = item as Record<string, unknown>;
      if (row.ref !== undefined && typeof row.ref !== "string") {
        throw new Error("package cbom dependency ref is not a string");
      }
      if (row.dependsOn !== undefined) {
        if (!Array.isArray(row.dependsOn) || row.dependsOn.some((entry) => typeof entry !== "string")) {
          throw new Error("package cbom dependency dependsOn is not a string list");
        }
      }
    }
  }
  return doc as CBOMDoc;
}

export type PackageFinding = {
  ruleId: string;
  assetRef: string;
  severity: string;
  deadline: string;
  message: string;
  source: string;
  locations: { location: string; line: number }[];
};

function evaluationResults(text: string): unknown[] {
  const pkg = parsePackage(text);
  const raw = pkg.bundle.artifacts?.evaluation;
  if (!raw) {
    throw new Error("package missing evaluation");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeB64(raw));
  } catch {
    throw new Error("package evaluation JSON is truncated or invalid");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("package evaluation is not an object");
  }
  const ev = parsed as { results?: unknown };
  if (!Array.isArray(ev.results) || ev.results.length === 0) {
    throw new Error("package evaluation results are not a list");
  }
  return ev.results;
}

function resultWithFindings(value: unknown): { row: Record<string, unknown>; findings: PackageFinding[] } {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("package evaluation result is not an object");
  }
  const row = value as Record<string, unknown>;
  if (!Array.isArray(row.findings)) {
    throw new Error("package evaluation findings are not a list");
  }
  return { row, findings: row.findings.map(parseFinding) };
}

/** Findings of every evaluation result, not only the first. */
export function findingsFromPackage(text: string): PackageFinding[] {
  return evaluationResults(text).flatMap((r) => resultWithFindings(r).findings);
}

export function evaluationFromPackage(text: string): {
  evaluationDate: string;
  policy: string;
  cbomDigest: string;
  resultDigest: string;
  findings: PackageFinding[];
} {
  const { row: first, findings } = resultWithFindings(evaluationResults(text)[0]);
  const evaluationDate = optionalString(first.evaluationDate, "evaluationDate");
  const policy = optionalString(first.policy, "policy");
  const policyVersion = optionalString(first.policyVersion, "policyVersion");
  return {
    evaluationDate,
    policy: policy ? policy + (policyVersion ? "@" + policyVersion : "") : "",
    cbomDigest: optionalString(first.cbomDigest, "cbomDigest"),
    resultDigest: optionalString(first.resultDigest, "resultDigest"),
    findings,
  };
}

function parseFinding(value: unknown): PackageFinding {
  if (!value || typeof value !== "object") {
    throw new Error("package evaluation finding is not an object");
  }
  const row = value as Record<string, unknown>;
  const locations = row.locations === undefined ? [] : parseLocations(row.locations);
  return {
    ruleId: requiredString(row.ruleId, "ruleId"),
    assetRef: requiredString(row.assetRef, "assetRef"),
    severity: requiredString(row.severity, "severity"),
    deadline: requiredString(row.deadline, "deadline"),
    message: requiredString(row.message, "message"),
    source: parseSource(row.source),
    locations,
  };
}

function parseLocations(value: unknown): { location: string; line: number }[] {
  if (!Array.isArray(value)) {
    throw new Error("package evaluation finding locations are not a list");
  }
  return value.map((item) => {
    if (!item || typeof item !== "object") {
      throw new Error("package evaluation finding location is not an object");
    }
    const row = item as Record<string, unknown>;
    if (typeof row.location !== "string" || typeof row.line !== "number") {
      throw new Error("package evaluation finding location fields are invalid");
    }
    return { location: row.location, line: row.line };
  });
}

function parseSource(value: unknown): string {
  if (value === undefined) return "";
  if (!value || typeof value !== "object") {
    throw new Error("package evaluation finding source is not an object");
  }
  const row = value as Record<string, unknown>;
  return [row.document, row.version, row.section, row.page]
    .filter((part) => typeof part === "string" && part)
    .join(", ");
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new Error("package evaluation finding " + field + " is not a string");
  }
  return value;
}

function optionalString(value: unknown, field: string): string {
  if (value === undefined) return "";
  if (typeof value !== "string") {
    throw new Error("package evaluation " + field + " is not a string");
  }
  return value;
}

export function packageBodiesReadable(text: string): boolean {
  try {
    parsePackage(text);
    cbomFromPackage(text);
    evaluationFromPackage(text);
    return true;
  } catch {
    return false;
  }
}

/** Checks readability only. verifiedForScreen decides whether the result belongs to this text. */
export function verifiedForPackage<T extends { ok: boolean }>(text: string, result: T | null): T | { ok: false; code: string; error: string } | null {
  if (!text) return null;
  if (result && !result.ok) return result;
  if (!packageBodiesReadable(text)) {
    return { ok: false, code: "schema", error: "package unreadable" };
  }
  return result;
}

export async function decisionsFromPackage(text: string): Promise<PackageDecision[]> {
  const pkg = parsePackage(text);
  const requests: PackageDecision[] = [];
  const approvals: { requestDigest: string; approver: string }[] = [];
  for (const raw of pkg.decisions) {
    const env = envelopeOf(raw);
    const stmt = statementFromEnvelope(env);
    const pred = stmt.predicate ?? {};
    if (stmt.predicateType?.includes("approval-request") && pred.kind) {
      const digest = await digestOfPayload(env.payload ?? "");
      requests.push({
        id: digest,
        kind: pred.kind,
        fingerprint: pred.fingerprint ?? "",
        requester: pred.requester?.id ?? "",
        issued: pred.issued ?? "",
        expires: pred.expires ?? "",
        reason: pred.reason ?? "",
        severity: pred.severity ?? "",
        approvals: [],
      });
    }
    if (stmt.predicateType?.includes("/approval/") && pred.requestDigest && pred.approver?.id) {
      approvals.push({ requestDigest: pred.requestDigest, approver: pred.approver.id });
    }
  }
  for (const req of requests) {
    req.approvals = approvals.filter((a) => a.requestDigest === req.id).map((a) => a.approver);
  }
  return requests;
}

function envelopeOf(raw: string): Envelope {
  const text = raw.trim().startsWith("{") ? raw : decodeB64(raw);
  try {
    return JSON.parse(text) as Envelope;
  } catch {
    throw new Error("decision envelope JSON is truncated or invalid");
  }
}

function statementFromEnvelope(env: Envelope): Statement {
  if (!env.payload) {
    throw new Error("decision envelope missing payload");
  }
  try {
    return JSON.parse(decodeB64(env.payload)) as Statement;
  } catch {
    throw new Error("decision statement JSON is truncated or invalid");
  }
}

async function digestOfPayload(payloadB64: string): Promise<string> {
  const bytes = decodeB64Bytes(payloadB64);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const hash = await crypto.subtle.digest("SHA-256", copy);
  return "sha256:" + [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function decodeB64(raw: string): string {
  return new TextDecoder().decode(decodeB64Bytes(raw));
}

function decodeB64Bytes(raw: string): Uint8Array {
  const bin = atob(raw);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}
