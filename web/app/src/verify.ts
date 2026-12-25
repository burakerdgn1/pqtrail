import { t } from "./i18n";
import { packageHasWitness } from "./package";

export type Check = {
  name: string;
  result: "passed" | "failed" | "unchecked" | string;
  keyId: string;
  code: string;
};

export type InclusionPath = {
  entry: string;
  leafIndex: number;
  treeSize: number;
  leafHash: string;
  siblings: string[];
  computedRoot: string;
  checkpointRoot: string;
};

export type WitnessView = {
  name: string;
  time: string;
};

/** The texts of Status.Note in internal/approval/types.go. */
const NOTES = ["consumed: action already applied", "unmatched: finding not in this scan"] as const;

export type DecisionNote = (typeof NOTES)[number];

export type DecisionResult = {
  id: string;
  kind: string;
  fingerprint: string;
  valid: boolean;
  reason: string;
  /** Set when the decision passes but accepts no finding of this package. */
  note?: DecisionNote;
};

export type VerifyOk = {
  ok: true;
  legacy: boolean;
  time: string;
  cbom: string;
  result: string;
  report: string;
  decisions: number;
  statements: number;
  decisionResults: DecisionResult[];
  checks: Check[];
  inclusion: InclusionPath[];
  witnesses: WitnessView[];
  warnings: string[];
};

export type VerifyFail = {
  ok: false;
  code: string;
  error: string;
  checks?: Check[];
  inclusion?: InclusionPath[];
};

export type VerifyResult = VerifyOk | VerifyFail;

type GoRuntime = {
  importObject: WebAssembly.Imports;
  run: (instance: WebAssembly.Instance) => Promise<void>;
};

declare global {
  interface Window {
    Go?: new () => GoRuntime;
  }
  // wasm_exec.js installs these on globalThis
  // eslint-disable-next-line no-var
  var fs: {
    read: (
      fd: number,
      buf: Uint8Array,
      offset: number,
      length: number,
      position: number | null,
      callback: (err: Error | null, n?: number) => void,
    ) => void;
    writeSync: (fd: number, buf: Uint8Array) => number;
  };
  // eslint-disable-next-line no-var
  var Go: new () => GoRuntime;
}

function loadScript(src: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[data-pq="${src}"]`);
    if (existing) {
      resolve();
      return;
    }
    const s = document.createElement("script");
    s.src = src;
    s.dataset.pq = src;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error(src + " failed to load"));
    document.head.appendChild(s);
  });
}

async function ensureRuntime(): Promise<void> {
  await loadScript("/wasm/wasm_exec.js");
  await loadScript("/wasm/restart.js");
}

function armIO(text: string): () => string {
  const stdinBytes = new TextEncoder().encode(text);
  let stdinOff = 0;
  let stdoutText = "";
  globalThis.fs.read = (fd, buf, offset, length, _position, callback) => {
    if (fd !== 0) {
      const err = new Error("EBADF") as Error & { code: string };
      err.code = "EBADF";
      callback(err);
      return;
    }
    const n = Math.max(0, Math.min(length, stdinBytes.length - stdinOff));
    if (n === 0) {
      callback(null, 0);
      return;
    }
    buf.set(stdinBytes.subarray(stdinOff, stdinOff + n), offset);
    stdinOff += n;
    callback(null, n);
  };
  globalThis.fs.writeSync = (fd, buf) => {
    if (fd === 1 || fd === 2) {
      stdoutText += new TextDecoder().decode(buf);
    }
    return buf.length;
  };
  return () => stdoutText;
}

async function fetchText(url: string): Promise<string> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(url + " could not be read (" + res.status + ")");
  }
  return res.text();
}

let lastRun: Promise<unknown> = Promise.resolve();

/** One run at a time: armIO replaces the global stdin and stdout. */
export function verifyPackage(
  packageText: string,
  keys: "f4" | "sample" = "f4",
  wasmBytes?: ArrayBuffer,
): Promise<VerifyResult> {
  const run = lastRun.then(() => runVerifier(packageText, keys, wasmBytes));
  lastRun = run.catch(() => undefined);
  return run;
}

async function runVerifier(
  packageText: string,
  keys: "f4" | "sample",
  wasmBytes?: ArrayBuffer,
): Promise<VerifyResult> {
  await ensureRuntime();
  const wasm = wasmBytes ?? (await (await fetch("/wasm/pqtrail.wasm")).arrayBuffer());
  const prefix = keys === "f4" ? "/demo/f4-" : "/demo/";
  const req = JSON.stringify({
    package: packageText,
    ed25519: await fetchText(prefix + "ed25519.pub"),
    mldsa65: await fetchText(prefix + "mldsa65.pub"),
    checkpoint: (await fetchText(prefix + "checkpoint.vkey")).trim(),
    // The verifier rejects a witness key without a witness line, and the reverse.
    witnesses: keys === "f4" || packageHasWitness(packageText) ? [(await fetchText(prefix + "witness.vkey")).trim()] : [],
    trustRoot: (await fetchText(keys === "f4" ? "/demo/f4-trust-root" : "/demo/trust-root")).trim(),
    allowLegacy: false,
  });
  const go = new Go();
  const inst = await WebAssembly.instantiate(wasm, go.importObject);
  const stdout = armIO(req);
  const running = go.run(inst.instance);
  const started = Date.now();
  let text = "";
  while (Date.now() - started < 60000) {
    text = stdout();
    if (text.includes("\n")) {
      break;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  await running.catch(() => undefined);
  const line = text.trim();
  if (!line) {
    return { ok: false, code: "empty", error: "verifier produced no output" };
  }
  return parseVerifyOutput(line);
}

export function parseVerifyOutput(line: string): VerifyResult {
  if (new TextEncoder().encode(line).length > 32 << 20) {
    return { ok: false, code: "schema", error: "verifier output exceeds size limit" };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return { ok: false, code: "schema", error: "verifier output is truncated or invalid JSON" };
  }
  if (!raw || typeof raw !== "object") {
    return { ok: false, code: "schema", error: "verifier output is not an object" };
  }
  const obj = raw as Record<string, unknown>;
  if (obj.ok === true) {
    const checks = parseChecks(obj.checks);
    const decisionResults = parseDecisionResults(obj.decisionResults);
    const inclusion = obj.inclusion === undefined ? [] : parseInclusion(obj.inclusion);
    const witnesses = obj.witnesses === undefined ? [] : parseWitnesses(obj.witnesses);
    const warnings = obj.warnings === undefined ? [] : parseWarnings(obj.warnings);
    if (
      !checks ||
      !decisionResults ||
      !inclusion ||
      !witnesses ||
      !warnings ||
      !sevenChecks(checks) ||
      !consistentOk(obj, checks, decisionResults)
    ) {
      return {
        ok: false,
        code: "schema",
        error: "verifier output has missing, malformed or contradicting fields",
        checks: checks ?? undefined,
      };
    }
    return {
      ok: true,
      legacy: obj.legacy === true,
      time: typeof obj.time === "string" ? obj.time : "",
      cbom: typeof obj.cbom === "string" ? obj.cbom : "",
      result: typeof obj.result === "string" ? obj.result : "",
      report: typeof obj.report === "string" ? obj.report : "",
      decisions: typeof obj.decisions === "number" ? obj.decisions : 0,
      statements: typeof obj.statements === "number" ? obj.statements : 0,
      decisionResults,
      checks,
      inclusion,
      witnesses,
      warnings,
    };
  }
  return {
    ok: false,
    code: typeof obj.code === "string" && obj.code ? obj.code : "schema",
    error: typeof obj.error === "string" && obj.error ? obj.error : "verification failed",
    checks: parseChecks(obj.checks) ?? undefined,
    inclusion: parseInclusion(obj.inclusion) ?? undefined,
  };
}

const CHECK_NAMES = [
  "ed25519",
  "ml-dsa-65",
  "merkle-inclusion",
  "checkpoint",
  "witness-time",
  "trust-chain",
  "decision-validity",
] as const;

function sevenChecks(checks: Check[]): boolean {
  if (checks.length !== CHECK_NAMES.length) return false;
  return CHECK_NAMES.every((name, i) => checks[i]?.name === name);
}

/**
 * An ok result never has an error. Its only code is "insufficient", for a decision
 * with too few approvals. One invalid decision fails decision-validity. Only a valid
 * decision has a note.
 * See annotate in cmd/pqtrail-wasm/decisions.go.
 */
function consistentOk(obj: Record<string, unknown>, checks: Check[], decisions: DecisionResult[]): boolean {
  const texts = [obj.time, obj.cbom, obj.result, obj.report, obj.code, obj.error];
  if (texts.some((v) => v !== undefined && typeof v !== "string") || obj.error) return false;
  if (obj.code && !(obj.code === "insufficient" && decisions.some((d) => !d.valid && d.reason === obj.code))) return false;
  if (decisions.some((d) => (d.valid ? d.reason !== "" : d.note !== undefined))) return false;
  return decisions.every((d) => d.valid) || checks.some((c) => c.name === "decision-validity" && c.result === "failed");
}

function parseChecks(value: unknown): Check[] | null {
  if (!Array.isArray(value)) return null;
  const out: Check[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const row = item as Record<string, unknown>;
    if (typeof row.name !== "string" || row.name === "") return null;
    if (row.result !== "passed" && row.result !== "failed" && row.result !== "unchecked") return null;
    if (typeof row.keyId !== "string" || typeof row.code !== "string") return null;
    out.push({ name: row.name, result: row.result, keyId: row.keyId, code: row.code });
  }
  return out;
}

function parseDecisionResults(value: unknown): DecisionResult[] | null {
  if (!Array.isArray(value)) return null;
  const out: DecisionResult[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const row = item as Record<string, unknown>;
    if (typeof row.id !== "string" || typeof row.kind !== "string" || typeof row.fingerprint !== "string") {
      return null;
    }
    if (typeof row.valid !== "boolean" || typeof row.reason !== "string") return null;
    // An unknown note is a state this page cannot name, so the result is rejected.
    const note = NOTES.find((n) => n === row.note);
    if (row.note !== undefined && !note) return null;
    out.push({
      id: row.id,
      kind: row.kind,
      fingerprint: row.fingerprint,
      valid: row.valid,
      reason: row.reason,
      ...(note ? { note } : {}),
    });
  }
  return out;
}

function parseInclusion(value: unknown): InclusionPath[] | null {
  if (!Array.isArray(value)) return null;
  const out: InclusionPath[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const row = item as Record<string, unknown>;
    if (typeof row.entry !== "string") return null;
    if (typeof row.leafIndex !== "number" || typeof row.treeSize !== "number") return null;
    if (typeof row.leafHash !== "string" || typeof row.computedRoot !== "string" || typeof row.checkpointRoot !== "string") {
      return null;
    }
    if (!Array.isArray(row.siblings) || row.siblings.some((s) => typeof s !== "string")) return null;
    out.push({
      entry: row.entry,
      leafIndex: row.leafIndex,
      treeSize: row.treeSize,
      leafHash: row.leafHash,
      siblings: row.siblings as string[],
      computedRoot: row.computedRoot,
      checkpointRoot: row.checkpointRoot,
    });
  }
  return out;
}

function parseWitnesses(value: unknown): WitnessView[] | null {
  if (!Array.isArray(value)) return null;
  const out: WitnessView[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const row = item as Record<string, unknown>;
    if (typeof row.name !== "string" || typeof row.time !== "string") return null;
    out.push({ name: row.name, time: row.time });
  }
  return out;
}

function parseWarnings(value: unknown): string[] | null {
  return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : null;
}

export function checkByName(result: VerifyResult | null, name: string): Check | undefined {
  return result?.checks?.find((c) => c.name === name);
}

export function humanError(code: string, lang: "en" | "de", check = ""): string {
  if (code === "evidence: signature verification failed" && check === "ed25519") {
    return lang === "de"
      ? "Die Ed25519-Signatur passt nicht zum vertrauenswürdigen Log-Schlüssel."
      : "The Ed25519 signature does not match the trusted log key.";
  }
  if (code === "evidence: signature verification failed" && check === "ml-dsa-65") {
    return lang === "de"
      ? "Die ML-DSA-65-Signatur passt nicht zum vertrauenswürdigen Log-Schlüssel."
      : "The ML-DSA-65 signature does not match the trusted log key.";
  }
  const table: Record<string, { en: string; de: string }> = {
    "approval: bad signature": {
      en: "An approval signature does not match the trust file.",
      de: "Eine Freigabesignatur passt nicht zur Vertrauensdatei.",
    },
    "evidence: signature verification failed": {
      en: "A signature does not match the trusted log key.",
      de: "Eine Signatur passt nicht zum vertrauenswürdigen Log-Schlüssel.",
    },
    "evidence: inclusion proof verification failed": {
      en: "The Merkle inclusion proof does not rebuild the checkpoint root.",
      de: "Der Merkle-Einschlussnachweis ergibt nicht die Checkpoint-Wurzel.",
    },
    "evidence: checkpoint signature verification failed": {
      en: "A checkpoint signature does not match the trusted log key.",
      de: "Eine Checkpoint-Signatur passt nicht zum vertrauenswürdigen Log-Schlüssel.",
    },
    "evidence: no cosignature by a trusted witness": {
      en: "No trusted witness cosigned this checkpoint, so there is no witness time.",
      de: "Kein vertrauenswürdiger Zeuge hat diesen Checkpoint mitunterzeichnet; es gibt keine Zeugenzeit.",
    },
    "evidence: trust root does not match version 1": {
      en: "The trust root does not match version 1 of the trust chain.",
      de: "Die Vertrauenswurzel passt nicht zu Version 1 der Vertrauenskette.",
    },
    "evidence: artifact digest mismatch": {
      en: "An artifact hash does not match the signed statement.",
      de: "Ein Artefakt-Hash passt nicht zur signierten Aussage.",
    },
    empty: { en: "The verifier produced no output.", de: "Der Prüfer lieferte keine Ausgabe." },
    "geçersiz: kanıt zamanı yok": {
      en: "The decision is invalid because the signed report has no evidence time.",
      de: "Die Entscheidung ist ungültig, weil der signierte Bericht keine Nachweiszeit trägt.",
    },
    "decision time not witnessed": {
      en: "The decision is invalid because no trusted witness confirms its evidence time.",
      de: "Die Entscheidung ist ungültig, weil kein vertrauenswürdiger Zeuge ihre Nachweiszeit bestätigt.",
    },
    "consumption time not witnessed": {
      en: "No trusted witness confirms when the approval was used, so it is not known whether it was still valid then.",
      de: "Kein vertrauenswürdiger Zeuge bestätigt, wann die Freigabe verwendet wurde; ob sie dann noch gültig war, ist nicht bekannt.",
    },
    "evidence time after witness time": {
      en: "The decision is invalid because the evidence time is later than the witness time.",
      de: "Die Entscheidung ist ungültig, weil die Nachweiszeit nach der Zeugenzeit liegt.",
    },
    "evidence time older than max skew": {
      en: "The decision is invalid because the evidence time is further before the witness time than allowed.",
      de: "Die Entscheidung ist ungültig, weil die Nachweiszeit weiter als erlaubt vor der Zeugenzeit liegt.",
    },
    "revoked in log": {
      en: "The decision is invalid because the transparency log contains its revocation.",
      de: "Die Entscheidung ist ungültig, weil das Transparenzlog ihren Widerruf enthält.",
    },
    schema: {
      en: "The verifier output did not match the expected schema.",
      de: "Die Prüferausgabe entsprach nicht dem erwarteten Schema.",
    },
    "evidence: invalid key material": {
      en: "The trusted key material is invalid.",
      de: "Das vertrauenswürdige Schlüsselmaterial ist ungültig.",
    },
    "evidence: unsupported DSSE payload type": {
      en: "An envelope uses an unsupported DSSE payload type.",
      de: "Ein Umschlag verwendet einen nicht unterstützten DSSE-Nutzlasttyp.",
    },
    "evidence: malformed DSSE envelope": {
      en: "A DSSE envelope is malformed.",
      de: "Ein DSSE-Umschlag ist fehlerhaft.",
    },
    "evidence: required signature missing": {
      en: "A required signature is missing.",
      de: "Eine erforderliche Signatur fehlt.",
    },
    "evidence: duplicate signature for key": {
      en: "A key signed the same envelope twice.",
      de: "Ein Schlüssel hat denselben Umschlag zweimal signiert.",
    },
    "evidence: too many signatures": {
      en: "An envelope carries too many signatures.",
      de: "Ein Umschlag trägt zu viele Signaturen.",
    },
    "evidence: malformed in-toto statement": {
      en: "An in-toto statement is malformed.",
      de: "Eine in-toto-Aussage ist fehlerhaft.",
    },
    "evidence: malformed predicate": {
      en: "A statement predicate is malformed.",
      de: "Ein Aussageprädikat ist fehlerhaft.",
    },
    "evidence: malformed bundle": {
      en: "The evidence bundle is malformed.",
      de: "Das Nachweisbündel ist fehlerhaft.",
    },
    "evidence: bundle is not in canonical encoding": {
      en: "The bundle is not in canonical encoding.",
      de: "Das Bündel liegt nicht in kanonischer Kodierung vor.",
    },
    "evidence: input exceeds size limit": {
      en: "The verifier input exceeds the size limit.",
      de: "Die Prüfereingabe überschreitet die Größenbegrenzung.",
    },
    "evidence: malformed checkpoint": {
      en: "The checkpoint is malformed.",
      de: "Der Checkpoint ist fehlerhaft.",
    },
    "evidence: checkpoint origin mismatch": {
      en: "The checkpoint origin does not match the trusted log.",
      de: "Der Checkpoint-Ursprung passt nicht zum vertrauenswürdigen Log.",
    },
    "evidence: leaf hash does not match envelope": {
      en: "The stored leaf hash is not bound to the envelope bytes.",
      de: "Der gespeicherte Blatt-Hash ist nicht an die Umschlagbytes gebunden.",
    },
    "evidence: log index outside checkpoint tree": {
      en: "A log index lies outside the checkpoint tree.",
      de: "Ein Log-Index liegt außerhalb des Checkpoint-Baums.",
    },
    "evidence: cannot read log": {
      en: "The transparency log could not be read.",
      de: "Das Transparenzlog konnte nicht gelesen werden.",
    },
    "evidence: log checkpoint invalid": {
      en: "The log checkpoint is invalid.",
      de: "Der Log-Checkpoint ist ungültig.",
    },
    "evidence: log checkpoint is older than bundle checkpoint": {
      en: "The log checkpoint is older than the bundle checkpoint.",
      de: "Der Log-Checkpoint ist älter als der Bündel-Checkpoint.",
    },
    "evidence: log consistency verification failed": {
      en: "The log consistency proof failed.",
      de: "Der Log-Konsistenznachweis ist fehlgeschlagen.",
    },
    "evidence: log entry does not match envelope": {
      en: "A log entry does not match the envelope.",
      de: "Ein Log-Eintrag passt nicht zum Umschlag.",
    },
    "evidence: statement subjects do not chain": {
      en: "The statement subjects do not form a chain.",
      de: "Die Aussage-Subjekte bilden keine Kette.",
    },
    "evidence: unexpected predicate type": {
      en: "A statement uses an unexpected predicate type.",
      de: "Eine Aussage verwendet einen unerwarteten Prädikattyp.",
    },
    "evidence: log is closed": {
      en: "The transparency log is closed.",
      de: "Das Transparenzlog ist geschlossen.",
    },
    "evidence: checkpoint has a signature line that is not from a trusted key": {
      en: "The checkpoint has a signature that is not from a trusted key.",
      de: "Der Checkpoint trägt eine Signatur, die nicht von einem vertrauenswürdigen Schlüssel stammt.",
    },
    "evidence: legacy bundle without a post-quantum checkpoint signature": {
      en: "This is a legacy bundle without a post-quantum checkpoint signature.",
      de: "Dies ist ein Legacy-Bündel ohne post-quantensichere Checkpoint-Signatur.",
    },
    "evidence: witness key is one of the log's own keys": {
      en: "The witness key is one of the log's own keys.",
      de: "Der Zeugenschlüssel ist einer der eigenen Schlüssel des Logs.",
    },
    "evidence: no report statement": {
      en: "The bundle has no report statement.",
      de: "Das Bündel enthält keine Berichtsaussage.",
    },
    "evidence: report records no evidence time": {
      en: "The signed report records no evidence time.",
      de: "Der signierte Bericht trägt keine Nachweiszeit.",
    },
    "evidence: evidence time is not UTC RFC3339": {
      en: "The evidence time is not UTC RFC3339.",
      de: "Die Nachweiszeit ist nicht UTC RFC3339.",
    },
    "trust: bad signature": {
      en: "A trust-file signature does not match.",
      de: "Eine Signatur der Vertrauensdatei passt nicht.",
    },
    "trust: missing signature": {
      en: "A trust-file signature is missing.",
      de: "Eine Signatur der Vertrauensdatei fehlt.",
    },
    "trust: wrong root": {
      en: "The trust root does not match the trust file.",
      de: "Die Vertrauenswurzel passt nicht zur Vertrauensdatei.",
    },
    "trust: unknown signer": {
      en: "A trust-file signer is not recognised.",
      de: "Ein Unterzeichner der Vertrauensdatei ist unbekannt.",
    },
    "trust: malformed input": {
      en: "The trust file is malformed.",
      de: "Die Vertrauensdatei ist fehlerhaft.",
    },
    "approval: malformed input": {
      en: "An approval statement is malformed.",
      de: "Eine Freigabeaussage ist fehlerhaft.",
    },
    "approval: validity window exceeds policy": {
      en: "An approval validity window exceeds the policy.",
      de: "Ein Freigabezeitraum überschreitet die Policy.",
    },
    "approval: trust digest mismatch": {
      en: "An approval trust digest does not match.",
      de: "Ein Freigabe-Vertrauensdigest passt nicht.",
    },
    "approval: replayed approval": {
      en: "An approval was replayed.",
      de: "Eine Freigabe wurde erneut eingespielt.",
    },
    "fingerprint: policy content mismatch": {
      en: "The recorded policy content does not match the verifier policy.",
      de: "Der aufgezeichnete Policy-Inhalt passt nicht zur Prüfer-Policy.",
    },
    "fingerprint: unhashable component": {
      en: "A component could not be hashed for its fingerprint.",
      de: "Eine Komponente konnte für den Fingerabdruck nicht gehasht werden.",
    },
    "evidence: key file already exists": {
      en: "A key file already exists.",
      de: "Eine Schlüsseldatei existiert bereits.",
    },
    "evidence: private key file permissions are wider than 0600": {
      en: "A private key file is readable by more than its owner.",
      de: "Eine private Schlüsseldatei ist für mehr als den Eigentümer lesbar.",
    },
    "evidence: invalid log origin name": {
      en: "The log origin name is invalid.",
      de: "Der Log-Ursprungsname ist ungültig.",
    },
    "approval: multiple consumptions": {
      en: "An approval was consumed twice.",
      de: "Eine Freigabe wurde zweimal verbraucht.",
    },
    "approval: consumption of risk-acceptance": {
      en: "A risk acceptance cannot be consumed as an action.",
      de: "Eine Risikoakzeptanz kann nicht als Aktion verbraucht werden.",
    },
    "approval: parameters digest mismatch": {
      en: "The consumption parameters do not match the approval.",
      de: "Die Verbrauchsparameter passen nicht zur Freigabe.",
    },
    "approval: consumption without an accepted approval": {
      en: "A consumption has no accepted approval.",
      de: "Ein Verbrauch hat keine angenommene Freigabe.",
    },
    "approval: expires after deadline": {
      en: "An approval expires after the finding deadline.",
      de: "Eine Freigabe läuft nach der Befundfrist ab.",
    },
    "trust: too few approvers": {
      en: "The trust file has too few approvers.",
      de: "Die Vertrauensdatei hat zu wenige Freigebende.",
    },
    "trust: duplicate key": {
      en: "The trust file repeats a key.",
      de: "Die Vertrauensdatei wiederholt einen Schlüssel.",
    },
    "trust: duplicate identity": {
      en: "The trust file repeats an identity.",
      de: "Die Vertrauensdatei wiederholt eine Identität.",
    },
    "trust: bad policy": {
      en: "The trust-file policy is invalid.",
      de: "Die Policy der Vertrauensdatei ist ungültig.",
    },
    "trust: skipped version": {
      en: "The trust file skipped a version.",
      de: "Die Vertrauensdatei hat eine Version übersprungen.",
    },
    "trust: forked version": {
      en: "The trust file has a forked version.",
      de: "Die Vertrauensdatei hat eine gegabelte Version.",
    },
    "trust: single signer": {
      en: "The trust file was signed by only one signer.",
      de: "Die Vertrauensdatei wurde nur von einem Unterzeichner signiert.",
    },
    "trust: missing possession": {
      en: "The trust file is missing a proof of possession.",
      de: "Der Vertrauensdatei fehlt ein Besitznachweis.",
    },
    "trust: key file already exists": {
      en: "A trust key file already exists.",
      de: "Eine Vertrauensschlüsseldatei existiert bereits.",
    },
    "trust: private key file permissions are wider than 0600": {
      en: "A trust private key file is readable by more than its owner.",
      de: "Eine private Vertrauensschlüsseldatei ist für mehr als den Eigentümer lesbar.",
    },
    "trust: invalid key": {
      en: "A trust key is invalid.",
      de: "Ein Vertrauensschlüssel ist ungültig.",
    },
  };
  if (table[code]) {
    return table[code][lang];
  }
  if (code) {
    return lang === "de" ? "Prüfung fehlgeschlagen: " + code : "Verification failed: " + code;
  }
  return lang === "de" ? "Prüfung fehlgeschlagen." : "Verification failed.";
}

export function noteText(note: DecisionNote, lang: "en" | "de"): string {
  return t(lang, note === "consumed: action already applied" ? "noteConsumed" : "noteUnmatched");
}

// What the verifier did not check, for lack of the log, or could not tell.
const WARNINGS: Record<string, Record<"note" | "text", { en: string; de: string }>> = {
  "revocation not checked: no log": {
    note: { en: "Revocations not checked", de: "Widerrufe nicht geprüft" },
    text: {
      en: "Revocations were not checked: this verification had no access to the log. A later revocation would not show here.",
      de: "Widerrufe wurden nicht geprüft: Diese Prüfung hatte keinen Zugriff auf das Log. Ein späterer Widerruf würde hier nicht erscheinen.",
    },
  },
  "consumption history not checked: no log": {
    note: { en: "Earlier uses not checked", de: "Frühere Verwendungen nicht geprüft" },
    text: {
      en: "The use of the approval was not checked against the log: this verification had no access to it. An earlier use, or a second one, would not show here.",
      de: "Die Verwendung der Genehmigung wurde nicht mit dem Log abgeglichen: Diese Prüfung hatte keinen Zugriff darauf. Eine frühere Verwendung oder eine zweite würde hier nicht erscheinen.",
    },
  },
  "legacy consumption without useID": {
    note: { en: "Use of the approval has no id", de: "Verwendung der Genehmigung ohne Kennung" },
    text: {
      en: "The record that the approval was used is of the old format, without an id of the use. A second use would look like the same record logged again.",
      de: "Der Eintrag über die Verwendung der Genehmigung hat das alte Format ohne Kennung der Verwendung. Eine zweite Verwendung sähe aus wie derselbe Eintrag, noch einmal protokolliert.",
    },
  },
};

const REPEATED = /^consumption repeated in the package: ([0-9]+) records count once$/;

function warningIn(kind: "note" | "text", warning: string, lang: "en" | "de"): string {
  if (Object.hasOwn(WARNINGS, warning)) return WARNINGS[warning][kind][lang];
  const n = REPEATED.exec(warning)?.[1];
  if (n === undefined) return warning;
  if (kind === "note") return lang === "de" ? `Verwendung ${n}-mal im Paket` : `Use recorded ${n} times`;
  return lang === "de"
    ? `Das Paket enthält ${n} Einträge über dieselbe Verwendung der Genehmigung. Sie zählen einmal.`
    : `The package holds ${n} records of the same use of the approval. They count once.`;
}

export function warningText(warning: string, lang: "en" | "de"): string {
  return warningIn("text", warning, lang);
}

/** " · Revocations not checked", for places that say verified or valid. */
export function warningNote(result: VerifyResult | null, lang: "en" | "de"): string {
  if (result?.ok !== true) return "";
  return result.warnings.map((w) => " · " + warningIn("note", w, lang)).join("");
}

export function checkTitle(name: string, lang: "en" | "de"): string {
  const table: Record<string, { en: string; de: string }> = {
    ed25519: { en: "Ed25519 signature", de: "Ed25519-Signatur" },
    "ml-dsa-65": { en: "ML-DSA-65 signature", de: "ML-DSA-65-Signatur" },
    "merkle-inclusion": { en: "Merkle inclusion proof", de: "Merkle-Einschlussnachweis" },
    checkpoint: { en: "Checkpoint signatures", de: "Checkpoint-Signaturen" },
    "witness-time": { en: "Witness time", de: "Zeugenzeit" },
    "trust-chain": { en: "Trust chain", de: "Vertrauenskette" },
    "decision-validity": { en: "Decision validity", de: "Entscheidungsgültigkeit" },
  };
  return table[name]?.[lang] ?? name;
}
