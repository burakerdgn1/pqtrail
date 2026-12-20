import {
  Link,
  Outlet,
  RouterProvider,
  createHashHistory,
  createRootRoute,
  createRoute,
  createRouter,
} from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import {
  approveActionCommand,
  approveCommand,
  assets,
  deadlineBoard,
  decisions,
  findings,
  milestones,
  scan,
  timelineAssets,
  type Finding,
  type Severity,
} from "./data";
import { t, type Lang } from "./i18n";
import { EvidenceSeal, StatusMark } from "./Seal";
import { useApp } from "./state";
import { checkTitle, humanError, verifyPackage, type InclusionPath, type VerifyResult } from "./verify";

const nav = [
  { to: "/", num: "01", key: "navOverview" as const },
  { to: "/inventory", num: "02", key: "navInventory" as const },
  { to: "/graph", num: "03", key: "navGraph" as const, later: true },
  { to: "/timeline", num: "04", key: "navTimeline" as const },
  { to: "/findings", num: "05", key: "navFindings" as const },
  { to: "/decisions", num: "06", key: "navDecisions" as const },
  { to: "/verify", num: "07", key: "navVerify" as const },
  { to: "/history", num: "08", key: "navHistory" as const, later: true },
];

function severityLabel(lang: Lang, s: Severity): string {
  const map = {
    en: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" },
    de: { critical: "Kritisch", high: "Hoch", medium: "Mittel", low: "Niedrig", info: "Info" },
  };
  return map[lang][s];
}

function SeverityBadge({ severity }: { severity: Severity }) {
  const { lang } = useApp();
  const mark = { critical: "▲", high: "◆", medium: "●", low: "■", info: "○" }[severity];
  const code = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" }[severity];
  return (
    <span className={"badge " + severity}>
      <span aria-hidden="true">{mark}</span>
      <span>
        {code} {severityLabel(lang, severity)}
      </span>
    </span>
  );
}

function Shell() {
  const { lang, setLang, theme, setTheme, verified } = useApp();
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.lang = lang;
  }, [theme, lang]);
  return (
    <>
      <a className="skip" href="#content">
        {t(lang, "skip")}
      </a>
      <div className="shell">
        <aside className="spine">
          <p className="brand">{t(lang, "product")}</p>
          <nav className="nav" aria-label={t(lang, "product")}>
            {nav.map((item) =>
              item.later ? (
                <span className="later" key={item.to}>
                  <span className="num">{item.num}</span>
                  <span>
                    {t(lang, item.key)} · {t(lang, "later")}
                  </span>
                </span>
              ) : (
                <Link
                  key={item.to}
                  to={item.to}
                  activeProps={{ "aria-current": "page" }}
                  activeOptions={{ exact: item.to === "/" }}
                >
                  <span className="num">{item.num}</span>
                  <span>{t(lang, item.key)}</span>
                </Link>
              ),
            )}
          </nav>
        </aside>
        <div className="main">
          <header className="top">
            <div>
              <div className="muted">
                {t(lang, "project")}: {scan.project}
              </div>
              <EvidenceSeal lang={lang} verified={verified} />
            </div>
            <div className="tools">
              <button type="button" onClick={() => setTheme(theme === "light" ? "dark" : "light")}>
                {theme === "light" ? t(lang, "themeDark") : t(lang, "themeLight")}
              </button>
              <label>
                {t(lang, "lang")}{" "}
                <select value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
                  <option value="en">English</option>
                  <option value="de">Deutsch</option>
                </select>
              </label>
            </div>
          </header>
          <main id="content" className="content">
            <Outlet />
          </main>
        </div>
      </div>
    </>
  );
}

function Overview() {
  const { lang, verified } = useApp();
  const next = milestones[0];
  return (
    <>
      <h1>{t(lang, "overviewTitle")}</h1>
      <section className="stand">
        <h2>{t(lang, "whereWeStand")}</h2>
        <p className="muted">{t(lang, "whereNote")}</p>
        <div className="stand-grid">
          {deadlineBoard.map((row) => (
            <div className="stand-cell" key={row.id}>
              <div className="muted">{t(lang, row.label)}</div>
              <div className="n">{row.count}</div>
            </div>
          ))}
          <div className="stand-cell">
            <div className="muted">{t(lang, "moscaAtRisk")}</div>
            <div className="n">{scan.moscaAtRisk}</div>
          </div>
        </div>
        <p>
          {t(lang, "nextDate")}: <span className="mono">{next.date}</span> · {next.source} ·{" "}
          {lang === "de" ? next.titleDe : next.titleEn}
        </p>
      </section>
      <div className="grid-2">
        <section className="panel">
          <h2>{t(lang, "lastScan")}</h2>
          <p>
            {t(lang, "target")}: {scan.target}
          </p>
          <p>
            {t(lang, "policy")}: {scan.policy}
          </p>
          <p>
            {t(lang, "evalDate")}: {scan.evaluationDate}{" "}
            <span className="muted">({scan.evaluationDateNote})</span>
          </p>
          <p>
            {t(lang, "assets")}: <span className="n-inline">{scan.resolved}</span> {t(lang, "resolved")},{" "}
            <span className="n-inline">{scan.unresolved}</span> {t(lang, "unresolved")}
          </p>
          <p className="muted">{t(lang, "unresolvedNone")}</p>
          <p className="muted">{t(lang, "contextNote")}</p>
        </section>
        <section className="panel">
          <h2>{t(lang, "evidence")}</h2>
          <EvidenceSeal lang={lang} verified={verified} />
          <p>
            {t(lang, "cbomDigest")}: <span className="mono">{scan.cbomDigest}</span>
          </p>
          <p>
            {t(lang, "resultDigest")}: <span className="mono">{scan.resultDigest}</span>
          </p>
        </section>
      </div>
      <h2>{t(lang, "findingsBySev")}</h2>
      <div className="stats">
        {(["critical", "high", "medium", "low", "info"] as Severity[]).map((s) => (
          <div className={"stat " + s} key={s}>
            <SeverityBadge severity={s} />
            <div className="n">{scan.findings[s]}</div>
          </div>
        ))}
      </div>
      <h2>{t(lang, "upcoming")}</h2>
      <p className="muted">{t(lang, "upcomingNote")}</p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t(lang, "assetDeadline")}</th>
              <th>{t(lang, "source")}</th>
              <th>{t(lang, "detail")}</th>
            </tr>
          </thead>
          <tbody>
            {milestones.map((m) => (
              <tr key={m.date + m.source}>
                <td className="mono nowrap">{m.date}</td>
                <td>{m.source}</td>
                <td>{lang === "de" ? m.titleDe : m.titleEn}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function yearPos(year: number): string {
  const pad = 6;
  return pad + ((year - 2026) / 9) * (100 - 2 * pad) + "%";
}

function moscaText(a: (typeof timelineAssets)[number], lang: Lang): string {
  if (!a.mosca) {
    return t(lang, "moscaNone");
  }
  const op = a.mosca.atRisk ? ">" : "≤";
  const formula = a.mosca.x + " + " + a.mosca.y + " " + op + " " + a.mosca.z;
  return a.mosca.atRisk ? formula + " · " + t(lang, "moscaRisk") : formula;
}

function Timeline() {
  const { lang } = useApp();
  const years = [2026, 2027, 2028, 2029, 2030, 2031, 2032, 2033, 2034, 2035];
  return (
    <>
      <h1>{t(lang, "timelineTitle")}</h1>
      <p className="muted">{t(lang, "timelineNote")}</p>
      <div className="band">
        <div className="band-track" role="img" aria-label={t(lang, "timelineTitle")}>
          {years.map((y) => (
            <span className="band-year" key={y} style={{ left: yearPos(y) }}>
              {y}
            </span>
          ))}
          {milestones.map((m) => {
            const year = Number(m.date.slice(0, 4));
            return <span className="band-tick" key={m.date + m.source} style={{ left: yearPos(year) }} />;
          })}
        </div>
        <ol className="band-legend">
          {milestones.map((m) => (
            <li key={m.date + m.source}>
              <span className="mono">{m.date}</span>
              <span>{m.source}</span>
              <span>{lang === "de" ? m.titleDe : m.titleEn}</span>
            </li>
          ))}
        </ol>
      </div>
      <ol className="asset-lanes">
        {timelineAssets.map((a) => {
          const year = a.deadline ? Number(a.deadline.slice(0, 4)) : 2026;
          return (
            <li key={a.bomRef}>
              <div className="lane-head">
                <div className="lane-name">{a.name}</div>
                <div className="mono">{a.deadline || t(lang, "actNow")}</div>
              </div>
              <div className="lane-track">
                <span className={"lane-dot" + (a.group === "now" ? " now" : "")} style={{ left: yearPos(year) }} />
              </div>
              <div className="lane-meta">
                <span>{moscaText(a, lang)}</span>
                <span className="mono">{a.locations}</span>
              </div>
            </li>
          );
        })}
      </ol>
    </>
  );
}

function Inventory() {
  const { lang } = useApp();
  const [q, setQ] = useState("");
  const [source, setSource] = useState("all");
  const [sort, setSort] = useState<"name" | "ref">("name");
  const [selected, setSelected] = useState("");
  const rows = useMemo(() => {
    const filtered = assets.filter((a) => {
      const hay = (a.name + " " + a.bomRef + " " + a.occurrences.map((o) => o.location).join(" ")).toLowerCase();
      return hay.includes(q.toLowerCase()) && (source === "all" || a.source === source);
    });
    return filtered.sort((a, b) =>
      sort === "name" ? a.name.localeCompare(b.name) : a.bomRef.localeCompare(b.bomRef),
    );
  }, [q, source, sort]);
  const current = rows.find((a) => a.bomRef === selected) ?? rows[0];
  return (
    <>
      <h1>{t(lang, "inventoryTitle")}</h1>
      <div className="toolbar">
        <label>
          {t(lang, "search")}
          <input value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <label>
          {t(lang, "filterAll")}
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="all">{t(lang, "all")}</option>
            <option value="jsts">jsts</option>
            <option value="keyfile">keyfile</option>
          </select>
        </label>
        <label>
          {t(lang, "sortName")}
          <select value={sort} onChange={(e) => setSort(e.target.value as "name" | "ref")}>
            <option value="name">{t(lang, "sortName")}</option>
            <option value="ref">{t(lang, "sortRef")}</option>
          </select>
        </label>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Asset</th>
              <th>bom-ref</th>
              <th>Primitive</th>
              <th>Source</th>
              <th>{t(lang, "occurrences")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.bomRef} className={a.bomRef === current?.bomRef ? "selected" : undefined}>
                <td>
                  <button type="button" className="rowlink nowrap" onClick={() => setSelected(a.bomRef)}>
                    {a.name}
                  </button>
                </td>
                <td className="mono nowrap">{a.bomRef}</td>
                <td>{a.primitive}</td>
                <td>{a.source}</td>
                <td className="nowrap">{a.occurrences.map((o) => o.location + ":" + o.line).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {current ? (
        <section className="panel follow">
          <h2>{current.name}</h2>
          <p className="mono">{current.bomRef}</p>
          <p>
            {t(lang, "cbom")}: <span className="mono">{scan.cbomDigest}</span>
          </p>
          <p>
            {t(lang, "fingerprint")}:{" "}
            {current.fingerprint ? <span className="mono">{current.fingerprint}</span> : t(lang, "noFingerprint")}
          </p>
          <h2>{t(lang, "occurrences")}</h2>
          {current.occurrences.map((o) => (
            <div key={o.location + o.line}>
              <p>
                {t(lang, "location")}: {o.location}:{o.line} · {o.context}
              </p>
              {o.snippet ? <p className="mono">{o.snippet}</p> : <p className="muted">{t(lang, "snippetMissing")}</p>}
              {o.snippetDigest ? (
                <p>
                  {t(lang, "snippetDigest")}: <span className="mono">{o.snippetDigest}</span>
                </p>
              ) : null}
            </div>
          ))}
        </section>
      ) : null}
    </>
  );
}

function recFor(ruleId: string, lang: Lang): string {
  if (ruleId === "TR02102-1-MD5") return t(lang, "recMd5");
  if (ruleId === "TR02102-1-EC-CURVE-UNKNOWN") return t(lang, "recCurve");
  if (ruleId === "TR02102-1-EC-PARAMS") return t(lang, "recParams");
  return t(lang, "recSig");
}

function statusText(lang: Lang, f: Finding): string {
  if (f.status === "accepted") return t(lang, "accepted");
  if (f.status === "expired") return t(lang, "expired");
  if (f.status === "resolved") return t(lang, "resolvedStatus");
  return t(lang, "open");
}

function Findings() {
  const { lang } = useApp();
  const [sev, setSev] = useState("all");
  const [selected, setSelected] = useState(findings[0]?.id ?? "");
  const rows = findings.filter((f) => sev === "all" || f.severity === sev);
  const current = findings.find((f) => f.id === selected) ?? rows[0];
  return (
    <>
      <h1>{t(lang, "findingsTitle")}</h1>
      <div className="toolbar">
        <label>
          {t(lang, "filterSeverity")}
          <select value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="all">{t(lang, "all")}</option>
            <option value="critical">critical</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
        </label>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t(lang, "filterSeverity")}</th>
              <th>{t(lang, "status")}</th>
              <th>{t(lang, "rule")}</th>
              <th>Asset</th>
              <th>{t(lang, "location")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className={f.id === current?.id ? "selected" : undefined}>
                <td>
                  <SeverityBadge severity={f.severity} />
                </td>
                <td>
                  {statusText(lang, f)}
                  {f.acceptance ? " (" + f.acceptance + ")" : ""}
                </td>
                <td>
                  <button type="button" className="rowlink nowrap" onClick={() => setSelected(f.id)}>
                    {f.ruleId}
                  </button>
                </td>
                <td className="nowrap">{f.assetName}</td>
                <td className="nowrap">{f.locations.map((l) => l.location + ":" + l.line).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {current ? (
        <section className="panel follow">
          <h2>{current.ruleId}</h2>
          <SeverityBadge severity={current.severity} />
          <p>{current.message}</p>
          <p>
            {t(lang, "source")}: {current.source}
          </p>
          <p>
            {t(lang, "status")}: {statusText(lang, current)}
            {current.acceptance ? " — " + current.acceptance : ""}
          </p>
          {!current.hashable ? <p>{t(lang, "unhashable")}</p> : null}
          <p>
            {t(lang, "recommendation")}: {recFor(current.ruleId, lang)}
          </p>
          {current.fingerprint ? <p className="mono">{current.fingerprint}</p> : null}
        </section>
      ) : null}
    </>
  );
}

function CopyCmd({ command }: { command: string }) {
  const { lang } = useApp();
  const [copied, setCopied] = useState(false);
  return (
    <div className="cmd">
      <code className="mono">{command}</code>
      <button
        type="button"
        className="btn"
        onClick={async () => {
          await navigator.clipboard.writeText(command);
          setCopied(true);
        }}
      >
        {copied ? t(lang, "copied") : t(lang, "copy")}
      </button>
    </div>
  );
}

function Decisions() {
  const { lang } = useApp();
  const r = decisions.risk;
  const a = decisions.action;
  return (
    <>
      <h1>{t(lang, "decisionsTitle")}</h1>
      <p className="muted">{t(lang, "noSign")}</p>
      <section className="panel">
        <h2>risk-acceptance · MD5</h2>
        <p className="muted">{t(lang, "inAcceptedPackage")}</p>
        <p className="mono">{r.id}</p>
        <p>
          {t(lang, "requester")}: {r.requester} · {t(lang, "issued")}: {r.issued} · {t(lang, "expires")}: {r.expires}
        </p>
        <p>
          {t(lang, "reason")}: {r.reason}
        </p>
        <p>
          {t(lang, "fourEyes")}: {r.approvals.length}/{r.required} {t(lang, "given")} — {r.approvals.join(", ")}
        </p>
        <p>{t(lang, "laterRevoke")}</p>
        <CopyCmd command={approveCommand} />
      </section>
      <section className="panel follow">
        <h2>action · {a.actionType}</h2>
        <p className="muted">{t(lang, "actionNotInPackage")}</p>
        <p className="mono">{a.id}</p>
        <p>
          {t(lang, "requester")}: {a.requester} · target {a.target}
        </p>
        <p>
          {t(lang, "reason")}: {a.reason}
        </p>
        <p>
          {t(lang, "fourEyes")}: {a.approvals.length}/{a.required} {t(lang, "given")} — {a.approvals.join(", ")}
        </p>
        <p>{t(lang, "consumed")}</p>
        <p className="mono">{a.secondConsume}</p>
        <CopyCmd command={approveActionCommand} />
      </section>
    </>
  );
}

function MerklePath({ paths, lang }: { paths: InclusionPath[]; lang: Lang }) {
  const [entry, setEntry] = useState(paths[0]?.entry ?? "");
  const [step, setStep] = useState(0);
  const path = paths.find((p) => p.entry === entry) ?? paths[0];
  const reduce = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  useEffect(() => {
    if (!path || reduce) {
      setStep(path ? path.siblings.length : 0);
      return;
    }
    setStep(0);
    const id = window.setInterval(() => {
      setStep((n) => (n >= path.siblings.length ? n : n + 1));
    }, 160);
    return () => window.clearInterval(id);
  }, [path, reduce]);
  if (!path) {
    return null;
  }
  const match = path.computedRoot !== "" && path.computedRoot === path.checkpointRoot;
  const last = path.siblings.length;
  return (
    <section className="panel follow">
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
      <p>
        {t(lang, "leafHash")}: <span className="mono">{path.leafHash}</span>
      </p>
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
      <ol className="merkle">
        <li className="on">{path.leafHash.slice(0, 12)}</li>
        {path.siblings.map((sib, i) => (
          <li key={sib + i} className={i < step ? "on" : undefined}>
            {sib.slice(0, 12)}
          </li>
        ))}
        <li className={step >= last ? (match ? "on" : "bad") : undefined}>{(path.computedRoot || "—").slice(0, 12)}</li>
      </ol>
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
      <p>{match ? t(lang, "rootsMatch") : t(lang, "rootsDiffer")}</p>
    </section>
  );
}

function VerifyScreen() {
  const { lang, verified, setVerified } = useApp();
  const [running, setRunning] = useState(false);
  const [raw, setRaw] = useState("");
  const [local, setLocal] = useState<VerifyResult | null>(verified);
  const [over, setOver] = useState(false);

  async function run(packageText: string, keys: "f4" | "sample" = "f4") {
    setRunning(true);
    try {
      const result = await verifyPackage(packageText, keys);
      setLocal(result);
      setVerified(result);
      setRaw(JSON.stringify(result, null, 2));
    } catch (err) {
      const fail: VerifyResult = {
        ok: false,
        code: "empty",
        error: err instanceof Error ? err.message : String(err),
      };
      setLocal(fail);
      setVerified(fail);
      setRaw(fail.error);
    } finally {
      setRunning(false);
    }
  }

  const checks = local?.checks ?? [];
  const failed = checks.find((c) => c.result === "failed");
  const inclusion = local?.inclusion ?? [];

  return (
    <>
      <h1>{t(lang, "verifyTitle")}</h1>
      <EvidenceSeal lang={lang} verified={local} />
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
            await run(await file.text());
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
              await run(await file.text());
            }
          }}
        />
      </label>
      <div className="toolbar">
        <button
          type="button"
          className="btn"
          onClick={async () => {
            const text = await (await fetch("/demo/f4-package.json")).text();
            await run(text);
          }}
        >
          {t(lang, "verifyDemo")}
        </button>
        <button
          type="button"
          className="btn"
          onClick={async () => {
            const text = await (await fetch("/demo/corrupt-signature.json")).text();
            await run(text, "sample");
          }}
        >
          {t(lang, "verifyCorrupt")}
        </button>
      </div>
      <ol className="steps">
        {(checks.length
          ? checks
          : [
              "ed25519",
              "ml-dsa-65",
              "merkle-inclusion",
              "checkpoint",
              "witness-time",
              "trust-chain",
              "decision-validity",
            ].map((name) => ({ name, result: running ? "pending" : "unchecked", keyId: "", code: "" }))
        ).map((c) => (
          <li key={c.name} className={c.result === "failed" ? "step-failed" : undefined}>
            <StatusMark result={c.result} lang={lang} />
            <div>
              <div>{checkTitle(c.name, lang)}</div>
              <div className="muted">
                {t(lang, "keyUsed")}: <span className="mono">{c.keyId || "—"}</span>
                {c.code ? (
                  <>
                    {" "}
                    · {t(lang, "errorCode")}: <span className="mono">{c.code}</span>
                  </>
                ) : null}
              </div>
              {c.result === "failed" ? <p>{humanError(c.code, lang)}</p> : null}
            </div>
          </li>
        ))}
      </ol>
      {failed ? (
        <p className="fail-banner">
          {t(lang, "checkExplain")}: {checkTitle(failed.name, lang)} — {humanError(failed.code, lang)}
        </p>
      ) : null}
      {local && !local.ok && !failed ? <p>{humanError(local.code, lang)}</p> : null}
      {inclusion.length ? <MerklePath paths={inclusion} lang={lang} /> : null}
      {local && local.ok
        ? local.decisionResults.map((d) => (
            <p key={d.id}>
              <StatusMark result={d.valid ? "passed" : "failed"} lang={lang} /> {d.kind}
              {d.reason ? " — " + d.reason : ""}
            </p>
          ))
        : null}
      <details>
        <summary>{t(lang, "technical")}</summary>
        <pre className="tech">{raw || "—"}</pre>
      </details>
    </>
  );
}

function Placeholder({ titleKey }: { titleKey: "navGraph" | "navHistory" }) {
  const { lang } = useApp();
  return (
    <>
      <h1>{t(lang, titleKey)}</h1>
      <p>{t(lang, "placeholder")}</p>
    </>
  );
}

const rootRoute = createRootRoute({ component: Shell });
const indexRoute = createRoute({ getParentRoute: () => rootRoute, path: "/", component: Overview });
const inventoryRoute = createRoute({ getParentRoute: () => rootRoute, path: "/inventory", component: Inventory });
const findingsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/findings", component: Findings });
const decisionsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/decisions", component: Decisions });
const verifyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/verify", component: VerifyScreen });
const timelineRoute = createRoute({ getParentRoute: () => rootRoute, path: "/timeline", component: Timeline });
const graphRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/graph",
  component: () => <Placeholder titleKey="navGraph" />,
});
const historyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/history",
  component: () => <Placeholder titleKey="navHistory" />,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  inventoryRoute,
  findingsRoute,
  decisionsRoute,
  verifyRoute,
  graphRoute,
  timelineRoute,
  historyRoute,
]);

const router = createRouter({
  routeTree,
  history: createHashHistory(),
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

export function App() {
  return <RouterProvider router={router} />;
}
