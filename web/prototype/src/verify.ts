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

export type DecisionResult = {
  id: string;
  kind: string;
  fingerprint: string;
  valid: boolean;
  reason: string;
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

export async function verifyPackage(
  packageText: string,
  keys: "f4" | "sample" = "f4",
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
    witnesses: keys === "f4" ? [(await fetchText("/demo/f4-witness.vkey")).trim()] : [],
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
  return JSON.parse(line) as VerifyResult;
}

export function checkByName(result: VerifyResult | null, name: string): Check | undefined {
  return result?.checks?.find((c) => c.name === name);
}

export function humanError(code: string, lang: "en" | "de"): string {
  const table: Record<string, { en: string; de: string }> = {
    "approval: bad signature": {
      en: "An approval signature does not match the trust file.",
      de: "Eine Freigabesignatur passt nicht zur Vertrauensdatei.",
    },
    "evidence: signature verification failed": {
      en: "A hybrid signature does not match the trusted log key.",
      de: "Eine hybride Signatur passt nicht zum vertrauenswürdigen Log-Schlüssel.",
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
  };
  if (table[code]) {
    return table[code][lang];
  }
  if (code) {
    return lang === "de" ? "Prüfung fehlgeschlagen: " + code : "Verification failed: " + code;
  }
  return lang === "de" ? "Prüfung fehlgeschlagen." : "Verification failed.";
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
