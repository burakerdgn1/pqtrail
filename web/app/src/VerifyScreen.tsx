import { useEffect, useState } from "react";
import { packageDigest, type VerifyRecord } from "./evidence";
import { t, type Lang } from "./i18n";
import { merklePanelCopy, shortId } from "./labels";
import { packageHasWitness, verifiedForPackage } from "./package";
import { StatusMark } from "./Seal";
import { useApp } from "./state";
import { checkTitle, humanError, noteText, verifyPackage, warningText, type InclusionPath, type VerifyResult } from "./verify";

const CHECK_NAMES = [
  "ed25519",
  "ml-dsa-65",
  "merkle-inclusion",
  "checkpoint",
  "witness-time",
  "trust-chain",
  "decision-validity",
] as const;

function MerklePath({
  paths,
  lang,
  merkleResult,
}: {
  paths: InclusionPath[];
  lang: Lang;
  merkleResult: string;
}) {
  const [entry, setEntry] = useState(paths[0]?.entry ?? "");
  const [step, setStep] = useState(0);
  const path = paths.find((p) => p.entry === entry) ?? paths[0];
  const reduce = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  useEffect(() => {
    if (!path) {
      setStep(0);
      return;
    }
    if (reduce) {
      setStep(path.siblings.length);
      return;
    }
    setStep(0);
    const id = window.setInterval(() => {
      setStep((n) => {
        if (n >= path.siblings.length) {
          window.clearInterval(id);
          return n;
        }
        return n + 1;
      });
    }, 160);
    return () => window.clearInterval(id);
  }, [path, reduce]);
  if (!path) {
    return null;
  }
  const copy = merklePanelCopy(lang, path, merkleResult);
  const match = copy.roots === t(lang, "rootsMatch");
  const last = path.siblings.length;
  return (
    <section className="panel follow merkle-panel">
      <h2>{checkTitle("merkle-inclusion", lang)}</h2>
      <p className="muted">{t(lang, "merkleNote")}</p>
      <div className="toolbar">
        {paths.map((p) => (
          <button
            key={p.entry}
            type="button"
            className={"btn" + (p.entry === path.entry ? " selected-btn" : "")}
            onClick={() => setEntry(p.entry)}
          >
            {p.entry}
          </button>
        ))}
      </div>
      <p>
        {t(lang, "leafIndex")}: <span className="n-inline">{path.leafIndex}</span> · {t(lang, "treeSize")}:{" "}
        <span className="n-inline">{path.treeSize}</span>
      </p>
      <p>{copy.leaf}</p>
      <div className="toolbar">
        <button type="button" className="btn" onClick={() => setStep((n) => Math.max(0, n - 1))} disabled={step <= 0}>
          {t(lang, "merklePrev")}
        </button>
        <button type="button" className="btn" onClick={() => setStep((n) => Math.min(last, n + 1))} disabled={step >= last}>
          {t(lang, "merkleNext")}
        </button>
        <span className="muted">
          {t(lang, "merkleStep")}: <span className="n-inline">{step}</span> / <span className="n-inline">{last}</span>
        </span>
      </div>
      <ol className={"merkle-path" + (reduce ? " static" : "")} aria-label={checkTitle("merkle-inclusion", lang)}>
        <li className="on">
          <span className="merkle-node">{t(lang, "merkleLeaf")}</span>
        </li>
        {path.siblings.map((sib, i) => (
          <li key={sib + i} className={i < step ? "on" : undefined}>
            <span className="merkle-node">
              {t(lang, "merkleSibling")} {i + 1}
            </span>
          </li>
        ))}
        <li className={step >= last ? (match ? "on" : "bad") : undefined}>
          <span className="merkle-node">{t(lang, "merkleRoot")}</span>
        </li>
      </ol>
      <p>{copy.roots}</p>
      <p className="muted">{t(lang, "hashesInDetail")}</p>
    </section>
  );
}

export function VerifyScreen({ evidenceError }: { evidenceError: boolean }) {
  const { lang, verified, screen, dispatchEvidence } = useApp();
  const packageText = screen.text;
  const [running, setRunning] = useState(false);
  const [raw, setRaw] = useState("");
  const [last, setLast] = useState<(VerifyRecord & { fromScreen: boolean }) | null>(null);
  const [over, setOver] = useState(false);
  const [keys, setKeys] = useState<"f4" | "sample">("f4");
  const [noWitness, setNoWitness] = useState(false);
  const [openStep, setOpenStep] = useState(0);

  async function run(text: string, keySet: "f4" | "sample" = keys) {
    const { projectId, scanId } = screen;
    const fromScreen = text === screen.text;
    let digest = "";
    // The reducer drops the record when the screen no longer shows these bytes.
    const finish = (result: VerifyResult) => {
      const record = { projectId, scanId, digest, result };
      setLast({ ...record, fromScreen });
      dispatchEvidence({ type: "verified", record });
    };
    setRunning(true);
    setNoWitness(keySet === "sample" && !packageHasWitness(text));
    try {
      digest = await packageDigest(text);
      const result = await verifyPackage(text, keySet);
      finish(verifiedForPackage(text, result) ?? result);
      setRaw(JSON.stringify(result, null, 2));
    } catch (err) {
      const fail: VerifyResult = {
        ok: false,
        code: "empty",
        error: err instanceof Error ? err.message : String(err),
      };
      finish(fail);
      setRaw(fail.error);
    } finally {
      setRunning(false);
    }
  }

  // A result goes away with the project, the scan or the API package it was made on.
  const shown =
    last &&
    last.projectId === screen.projectId &&
    last.scanId === screen.scanId &&
    (!last.fromScreen || last.digest === screen.digest)
      ? last
      : null;
  const local = shown ? shown.result : verified;
  const otherPackage = shown !== null && shown.digest !== screen.digest;
  const checks = local?.checks ?? [];
  const failed = checks.find((c) => c.result === "failed");
  const inclusion = local?.inclusion ?? [];
  const merkleResult = checks.find((c) => c.name === "merkle-inclusion")?.result ?? "unchecked";
  const decisionRows = local?.ok === true && Array.isArray(local.decisionResults) ? local.decisionResults : [];
  const rail = checks.length
    ? checks
    : CHECK_NAMES.map((name) => ({ name, result: running ? "pending" : "unchecked", keyId: "", code: "" }));
  const current = rail[Math.min(openStep, rail.length - 1)] ?? rail[0];

  useEffect(() => {
    const failAt = rail.findIndex((c) => c.result === "failed");
    if (failAt >= 0) setOpenStep(failAt);
  }, [local]);

  return (
    <div className="verify-screen">
      <h1>{t(lang, "verifyTitle")}</h1>
      {evidenceError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
      <div className="verify-stage">
        <label
          className={"dropzone" + (over ? " over" : "")}
          onDragEnter={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={async (e) => {
            e.preventDefault();
            setOver(false);
            const file = e.dataTransfer.files[0];
            if (file) {
              await run(await file.text(), keys);
            }
          }}
        >
          <p>{t(lang, "drop")}</p>
          <p className="muted">{t(lang, "dropHint")}</p>
          <span className="drop-choose">{t(lang, "chooseFile")}</span>
          <input
            className="file-input"
            type="file"
            accept="application/json,.json"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (file) {
                await run(await file.text(), keys);
              }
            }}
          />
        </label>
        <div className="verify-actions panel">
          <label>
            {t(lang, "keySet")}{" "}
            <select value={keys} onChange={(e) => setKeys(e.target.value as "f4" | "sample")}>
              <option value="f4">{t(lang, "keySetF4")}</option>
              <option value="sample">{t(lang, "keySetSample")}</option>
            </select>
          </label>
          <p className="muted">{keys === "f4" ? t(lang, "trustF4") : t(lang, "trustSample")}</p>
          <div className="toolbar">
            <button type="button" className="btn" disabled={!packageText} onClick={() => void run(packageText, keys)}>
              {t(lang, "verifyApi")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const text = await (await fetch("/demo/f4-package.json")).text();
                setKeys("f4");
                await run(text, "f4");
              }}
            >
              {t(lang, "verifyDemo")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const text = await (await fetch("/demo/corrupt-signature.json")).text();
                setKeys("sample");
                await run(text, "sample");
              }}
            >
              {t(lang, "verifyCorrupt")}
            </button>
          </div>
          {noWitness ? <p>{t(lang, "sampleNoWitness")}</p> : null}
          {otherPackage ? <p>{t(lang, "otherPackage")}</p> : null}
        </div>
      </div>
      <h2 className="checks-heading">{t(lang, "checksRail")}</h2>
      <ol className="step-rail" aria-label={t(lang, "checksRail")}>
        {rail.map((c, i) => (
          <li key={c.name} className={(c.result === "failed" ? "step-failed" : "") + (i === openStep ? " step-open" : "")}>
            <button type="button" className="step-btn" aria-current={i === openStep ? "step" : undefined} onClick={() => setOpenStep(i)}>
              <span className="step-num">{String(i + 1).padStart(2, "0")}</span>
              <StatusMark result={c.result} lang={lang} />
              <span className="step-name">{checkTitle(c.name, lang)}</span>
            </button>
          </li>
        ))}
      </ol>
      {current ? (
        <div className={"step-detail" + (current.result === "failed" ? " step-failed" : "")}>
          <p>
            {t(lang, "checkStep")} {rail.findIndex((c) => c.name === current.name) + 1}: {checkTitle(current.name, lang)}
          </p>
          <StatusMark result={current.result} lang={lang} />
          <p className="muted">{t(lang, "keyInDetail")}</p>
          {current.code ? (
            <p>
              {t(lang, "errorCode")}: <span className="mono">{current.code}</span>
            </p>
          ) : null}
          {current.result === "failed" ? <p>{humanError(current.code, lang, current.name)}</p> : null}
        </div>
      ) : null}
      {failed ? (
        <p className="fail-banner">
          {t(lang, "checkExplain")}: {checkTitle(failed.name, lang)} — {humanError(failed.code, lang, failed.name)}
        </p>
      ) : null}
      {local && !local.ok && !failed ? <p>{humanError(local.code, lang)}</p> : null}
      {local?.ok === true && local.warnings.length ? (
        <section className="panel follow">
          <h2>{t(lang, "warnings")}</h2>
          {local.warnings.map((w) => (
            <p key={w}>{warningText(w, lang)}</p>
          ))}
        </section>
      ) : null}
      {inclusion.length ? <MerklePath paths={inclusion} lang={lang} merkleResult={merkleResult} /> : null}
      {decisionRows.map((d) => (
        <p key={d.id}>
          <StatusMark result={d.valid ? "passed" : "failed"} lang={lang} /> {d.kind}
          {d.reason ? " — " + humanError(d.reason, lang) : ""}
          {d.note ? " — " + noteText(d.note, lang) : ""}
        </p>
      ))}
      <details>
        <summary>{t(lang, "technical")}</summary>
        {rail.some((c) => c.keyId) ? (
          <ul className="tech-keys">
            {rail.map((c) => (
              <li key={c.name}>
                {checkTitle(c.name, lang)} · {t(lang, "keyUsed")}: <span className="mono">{c.keyId || "—"}</span>
                {c.keyId ? <span className="muted"> ({shortId(c.keyId)})</span> : null}
              </li>
            ))}
          </ul>
        ) : null}
        {inclusion.map((path) => (
          <div key={path.entry} className="tech-merkle">
            <p>
              {t(lang, "merkleHashes")}: {path.entry}
            </p>
            <p>
              {t(lang, "leafHash")}: <span className="mono">{path.leafHash || "—"}</span>
            </p>
            <p>{t(lang, "siblings")}:</p>
            <ul className="sibs">
              {path.siblings.map((sib) => (
                <li className="mono" key={sib}>
                  {sib}
                </li>
              ))}
            </ul>
            <p>
              {t(lang, "computedRoot")}: <span className="mono">{path.computedRoot || "—"}</span>
            </p>
            <p>
              {t(lang, "checkpointRoot")}: <span className="mono">{path.checkpointRoot}</span>
            </p>
          </div>
        ))}
        <pre className="tech" tabIndex={0}>
          {(shown && raw) || "—"}
        </pre>
      </details>
    </div>
  );
}
