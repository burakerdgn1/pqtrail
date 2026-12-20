import { useQuery } from "@tanstack/react-query";
import {
  Link,
  Outlet,
  RouterProvider,
  createHashHistory,
  createRootRoute,
  createRoute,
  createRouter,
} from "@tanstack/react-router";
import {
  Background,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import { useEffect, useMemo, useState } from "react";
import { acceptanceView } from "./accept";
import {
  getEvidencePackage,
  listAssets,
  listFindings,
  listHistory,
  listProjects,
  listScans,
  type AssetItem,
  type FindingItem,
} from "./api";
import { approveCommand, requestCommand, revokeCommand } from "./data";
import { graphFromAssets, graphFromCBOM, graphWindow } from "./graph";
import { t, type Lang } from "./i18n";
import {
  countAssetResolutions,
  findingStatusLabel,
  historyChangeLabel,
  merklePanelCopy,
} from "./labels";
import { datePos, milestones, tickLabel, tickOffset } from "./milestones";
import { moscaBars, moscaDefaults, moscaFor } from "./mosca";
import { cbomFromPackage, decisionsFromPackage, evaluationFromPackage, packageBodiesReadable, verifiedForPackage, type PackageDecision } from "./package";
import { EvidenceSeal, StatusMark } from "./Seal";
import { skipToContent } from "./skip";
import { useApp } from "./state";
import { checkTitle, humanError, verifyPackage, type InclusionPath, type VerifyResult } from "./verify";

type Severity = "critical" | "high" | "medium" | "low" | "info";

const nav = [
  { to: "/", num: "01", key: "navOverview" as const },
  { to: "/inventory", num: "02", key: "navInventory" as const },
  { to: "/graph", num: "03", key: "navGraph" as const },
  { to: "/timeline", num: "04", key: "navTimeline" as const },
  { to: "/findings", num: "05", key: "navFindings" as const },
  { to: "/decisions", num: "06", key: "navDecisions" as const },
  { to: "/verify", num: "07", key: "navVerify" as const },
  { to: "/history", num: "08", key: "navHistory" as const },
];

function asSeverity(s: string): Severity {
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") return s;
  return "info";
}

function severityLabel(lang: Lang, s: Severity): string {
  const key = { critical: "sevCritical", high: "sevHigh", medium: "sevMedium", low: "sevLow", info: "sevInfo" } as const;
  return t(lang, key[s]);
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

function useProjectData() {
  const { projectId, setProjectId, setPackageText } = useApp();
  const projects = useQuery({ queryKey: ["projects"], queryFn: listProjects });
  useEffect(() => {
    if (!projectId && projects.data?.[0]) {
      setProjectId(projects.data[0].id);
    }
  }, [projectId, projects.data, setProjectId]);
  const scans = useQuery({
    queryKey: ["scans", projectId],
    queryFn: () => listScans(projectId),
    enabled: Boolean(projectId),
  });
  const assets = useQuery({
    queryKey: ["assets", projectId],
    queryFn: () => listAssets(projectId),
    enabled: Boolean(projectId),
  });
  const findings = useQuery({
    queryKey: ["findings", projectId],
    queryFn: () => listFindings(projectId),
    enabled: Boolean(projectId),
  });
  const history = useQuery({
    queryKey: ["history", projectId],
    queryFn: () => listHistory(projectId),
    enabled: Boolean(projectId),
  });
  const latest = [...(scans.data ?? [])].sort((a, b) => a.scannedAt.localeCompare(b.scannedAt)).at(-1);
  const evidence = useQuery({
    queryKey: ["evidence", latest?.id],
    queryFn: () => getEvidencePackage(latest!.id),
    enabled: Boolean(latest?.id),
    retry: false,
  });
  useEffect(() => {
    if (evidence.data) {
      setPackageText(evidence.data);
    }
  }, [evidence.data, setPackageText]);
  return { projects, scans, assets, findings, history, evidence, latest };
}

function usePackageDecisions(packageText: string): PackageDecision[] {
  const [rows, setRows] = useState<PackageDecision[]>([]);
  useEffect(() => {
    let cancelled = false;
    if (!packageText) {
      setRows([]);
      return;
    }
    decisionsFromPackage(packageText)
      .then((next) => {
        if (!cancelled) setRows(next);
      })
      .catch(() => {
        if (!cancelled) setRows([]);
      });
    return () => {
      cancelled = true;
    };
  }, [packageText]);
  return rows;
}

function LoadState({ pending, error }: { pending: boolean; error: boolean }) {
  const { lang } = useApp();
  if (pending) return <p>{t(lang, "loading")}</p>;
  if (error) return <p>{t(lang, "loadError")}</p>;
  return null;
}

function Shell() {
  const { lang, setLang, theme, setTheme, verified, packageText, projectId, setProjectId } = useApp();
  const { projects } = useProjectData();
  const sealVerified = verifiedForPackage(packageText, verified);
  const project = projects.data?.find((p) => p.id === projectId);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.lang = lang;
  }, [theme, lang]);
  return (
    <>
      <a
        className="skip"
        href="#content"
        onClick={(e) => {
          skipToContent(e, window.location, document.getElementById("content"));
        }}
      >
        {t(lang, "skip")}
      </a>
      <div className="shell">
        <aside className="spine">
          <p className="brand">{t(lang, "product")}</p>
          <nav className="nav" aria-label={t(lang, "product")}>
            {nav.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                activeProps={{ "aria-current": "page" }}
                activeOptions={{ exact: item.to === "/" }}
              >
                <span className="num">{item.num}</span>
                <span>{t(lang, item.key)}</span>
              </Link>
            ))}
          </nav>
        </aside>
        <div className="main">
          <header className="top">
            <div>
              <div className="muted">
                {t(lang, "project")}: {project?.name ?? "—"}
              </div>
              {projects.data && projects.data.length > 1 ? (
                <label>
                  {t(lang, "selectProject")}{" "}
                  <select value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                    {projects.data.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
              <EvidenceSeal lang={lang} verified={sealVerified} />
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
          <main id="content" className="content" tabIndex={-1}>
            <Outlet />
          </main>
        </div>
      </div>
    </>
  );
}

function deadlineBoard(findings: FindingItem[]) {
  const counts = { now: 0, y2027: 0, y2028: 0, y2029: 0, y2030: 0, y2031: 0, y2035: 0 };
  for (const f of findings) {
    if (!f.deadline) counts.now += 1;
    else if (f.deadline <= "2027-12-31") counts.y2027 += 1;
    else if (f.deadline <= "2028-12-31") counts.y2028 += 1;
    else if (f.deadline <= "2029-12-31") counts.y2029 += 1;
    else if (f.deadline <= "2030-12-31") counts.y2030 += 1;
    else if (f.deadline <= "2031-12-31") counts.y2031 += 1;
    else counts.y2035 += 1;
  }
  return counts;
}

function Overview() {
  const { lang, verified, packageText } = useApp();
  const { projects, scans, assets, findings, latest, evidence } = useProjectData();
  const pending = projects.isPending || scans.isPending || assets.isPending || findings.isPending;
  const error = projects.isError || scans.isError || assets.isError || findings.isError;
  const rows = findings.data ?? [];
  const board = deadlineBoard(rows);
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of rows) sev[asSeverity(f.severity)] += 1;
  const moscaAtRisk = (assets.data ?? []).filter((a) => moscaFor(a.primitive)?.atRisk).length;
  const { resolved, unresolved } = countAssetResolutions(assets.data ?? []);
  const bodiesOK = !packageText || packageBodiesReadable(packageText);
  const evalInfo = packageText && bodiesOK ? safeEval(packageText) : null;
  const next = milestones.find((m) => m.date >= (evalInfo?.evaluationDate || "2026-12-19")) ?? milestones[0];
  return (
    <>
      <h1>{t(lang, "overviewTitle")}</h1>
      <LoadState pending={pending} error={error} />
      {packageText && !bodiesOK ? <p>{t(lang, "packageUnreadable")}</p> : null}
      {projects.data?.length === 0 ? <p>{t(lang, "noProject")}</p> : null}
      <section className="stand">
        <h2>{t(lang, "whereWeStand")}</h2>
        <p className="muted">{t(lang, "whereNote")}</p>
        <div className="stand-grid">
          <div className="stand-cell">
            <div className="muted">{t(lang, "actNow")}</div>
            <div className="n">{board.now}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2027")}</div>
            <div className="n">{board.y2027}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2028")}</div>
            <div className="n">{board.y2028}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2029")}</div>
            <div className="n">{board.y2029}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2030")}</div>
            <div className="n">{board.y2030}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2031")}</div>
            <div className="n">{board.y2031}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "by2035")}</div>
            <div className="n">{board.y2035}</div>
          </div>
          <div className="stand-cell">
            <div className="muted">{t(lang, "moscaAtRisk")}</div>
            <div className="n">{moscaAtRisk}</div>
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
            {t(lang, "scanId")}: <span className="mono">{latest?.id ?? "—"}</span>
          </p>
          <p>
            {t(lang, "policy")}: {evalInfo?.policy || "—"}
          </p>
          <p>
            {t(lang, "evalDate")}: {evalInfo?.evaluationDate || "—"}
          </p>
          <p>
            {t(lang, "assets")}: <span className="n-inline">{resolved}</span> {t(lang, "resolved")},{" "}
            <span className="n-inline">{unresolved}</span> {t(lang, "unresolved")}
          </p>
          <p className="muted">{t(lang, "contextNote")}</p>
        </section>
        <section className="panel">
          <h2>{t(lang, "evidence")}</h2>
          <EvidenceSeal lang={lang} verified={verifiedForPackage(packageText, verified)} />
          {evidence.isError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
          <p>
            {t(lang, "cbomDigest")}: <span className="mono">{latest?.cbomDigest ?? "—"}</span>
          </p>
          <p>
            {t(lang, "resultDigest")}: <span className="mono">{evalInfo?.resultDigest || "—"}</span>
          </p>
        </section>
      </div>
      <h2>{t(lang, "findingsBySev")}</h2>
      <div className="stats">
        {(["critical", "high", "medium", "low", "info"] as Severity[]).map((s) => (
          <div className={"stat " + s} key={s}>
            <SeverityBadge severity={s} />
            <div className="n">{sev[s]}</div>
          </div>
        ))}
      </div>
      <h2>{t(lang, "upcoming")}</h2>
      <p className="muted">{t(lang, "upcomingNote")}</p>
      <div className="table-wrap" tabIndex={0}>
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
              <tr key={m.id}>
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
  return datePos(year + "-01-01");
}

function Timeline() {
  const { lang } = useApp();
  const { assets, findings } = useProjectData();
  const years = [2026, 2027, 2028, 2029, 2030, 2031, 2032, 2033, 2034, 2035];
  const findingByAsset = new Map<string, FindingItem[]>();
  for (const f of findings.data ?? []) {
    const list = findingByAsset.get(f.assetId) ?? [];
    list.push(f);
    findingByAsset.set(f.assetId, list);
  }
  return (
    <>
      <h1>{t(lang, "timelineTitle")}</h1>
      <p className="muted">{t(lang, "timelineNote")}</p>
      <p>{t(lang, "moscaFormula")}</p>
      <LoadState pending={assets.isPending || findings.isPending} error={assets.isError || findings.isError} />
      <div className="band">
        <div className="band-track">
          {years.map((y) => (
            <span
              className={"band-year" + (milestones.some((m) => m.date.startsWith(String(y))) ? "" : " band-year-minor")}
              key={y}
              style={{ left: yearPos(y) }}
            >
              {y}
            </span>
          ))}
          <span className="band-threat" style={{ left: yearPos(moscaDefaults.threatYear) }}>
            <span>
              {t(lang, "threatYear")} {moscaDefaults.threatYear}
            </span>
          </span>
          {milestones.map((m) => {
            const shift = tickOffset(m.date, m.id);
            return (
              <span
                className="band-tick"
                key={m.id}
                style={{ left: "calc(" + datePos(m.date) + " + " + shift + "rem)" }}
              >
                {tickLabel(m.date)}
              </span>
            );
          })}
        </div>
        <ol className="band-legend" aria-label={t(lang, "timelineTitle")}>
          {milestones.map((m) => (
            <li key={m.id}>
              <span className="mono">{m.date}</span>
              <span>{m.source}</span>
              <span>{lang === "de" ? m.titleDe : m.titleEn}</span>
            </li>
          ))}
        </ol>
      </div>
      <ol className="asset-lanes">
        {(assets.data ?? []).map((a) => {
          const related = findingByAsset.get(a.id) ?? [];
          const deadline = related.map((f) => f.deadline).filter(Boolean).sort()[0] ?? "";
          const year = deadline ? Number(deadline.slice(0, 4)) : 2026;
          const mosca = moscaFor(a.primitive);
          const bars = mosca ? moscaBars(mosca) : null;
          return (
            <li key={a.id}>
              <div className="lane-head">
                <div className="lane-name">{a.name}</div>
                <div className="mono">{deadline || t(lang, "actNow")}</div>
              </div>
              <div className="lane-track">
                <span className={"lane-dot" + (!deadline ? " now" : "")} style={{ left: yearPos(year) }} />
              </div>
              {bars ? (
                <div className="mosca">
                  <div className="mosca-row">
                    <span>{t(lang, "moscaNeed")}</span>
                    <span className="mosca-bar need">
                      <span style={{ width: bars.needPct + "%" }} />
                    </span>
                    <span className="n-inline">{bars.need}</span>
                  </div>
                  <div className="mosca-row">
                    <span>{t(lang, "moscaHave")}</span>
                    <span className="mosca-bar">
                      <span style={{ width: bars.havePct + "%" }} />
                    </span>
                    <span className="n-inline">{bars.have}</span>
                  </div>
                </div>
              ) : (
                <p className="muted">{t(lang, "moscaNone")}</p>
              )}
              <div className="lane-meta">
                <span className="mono">{a.occurrences.map((o) => o.location + ":" + o.line).join(", ")}</span>
              </div>
            </li>
          );
        })}
      </ol>
    </>
  );
}

function Inventory() {
  const { lang, packageText } = useApp();
  const { assets, latest } = useProjectData();
  const [q, setQ] = useState("");
  const [source, setSource] = useState("all");
  const [sort, setSort] = useState<"name" | "ref">("name");
  const [selected, setSelected] = useState("");
  const sources = [...new Set((assets.data ?? []).map((a) => a.source).filter(Boolean))];
  const rows = useMemo(() => {
    const filtered = (assets.data ?? []).filter((a) => {
      const hay = (a.name + " " + a.stableId + " " + a.occurrences.map((o) => o.location).join(" ")).toLowerCase();
      return hay.includes(q.toLowerCase()) && (source === "all" || a.source === source);
    });
    return filtered.sort((a, b) =>
      sort === "name" ? a.name.localeCompare(b.name) : a.stableId.localeCompare(b.stableId),
    );
  }, [assets.data, q, source, sort]);
  const current = rows.find((a) => a.stableId === selected) ?? rows[0];
  return (
    <>
      <h1>{t(lang, "inventoryTitle")}</h1>
      <LoadState pending={assets.isPending} error={assets.isError} />
      <div className="toolbar">
        <label>
          {t(lang, "search")}
          <input value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <label>
          {t(lang, "filterAll")}
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="all">{t(lang, "all")}</option>
            {sources.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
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
      <div className="table-wrap" tabIndex={0}>
        <table>
          <thead>
            <tr>
              <th>{t(lang, "colAsset")}</th>
              <th>{t(lang, "colBomRef")}</th>
              <th>{t(lang, "colPrimitive")}</th>
              <th>{t(lang, "colSource")}</th>
              <th>{t(lang, "occurrences")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={a.stableId === current?.stableId ? "selected" : undefined}>
                <td>
                  <button type="button" className="rowlink nowrap" onClick={() => setSelected(a.stableId)}>
                    {a.name}
                  </button>
                </td>
                <td className="mono nowrap">{a.stableId}</td>
                <td>{a.primitive}</td>
                <td>{a.source}</td>
                <td className="nowrap">{a.occurrences.map((o) => o.location + ":" + o.line).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {current ? <AssetDetail asset={current} digest={latest?.cbomDigest ?? ""} packageText={packageText} /> : null}
    </>
  );
}

function AssetDetail({
  asset,
  digest,
  packageText,
}: {
  asset: AssetItem;
  digest: string;
  packageText: string;
}) {
  const { lang } = useApp();
  void packageText;
  return (
    <section className="panel follow">
      <h2>{asset.name}</h2>
      <p className="mono">{asset.stableId}</p>
      <p>
        {t(lang, "resolution")}: {asset.resolution}
      </p>
      <p>
        {t(lang, "cbom")}: <span className="mono">{digest}</span>
      </p>
      <h2>{t(lang, "occurrences")}</h2>
      {asset.occurrences.map((o) => (
        <div key={o.location + o.line}>
          <p>
            {t(lang, "location")}: {o.location}:{o.line}
          </p>
          {o.snippetDigest ? (
            <p>
              {t(lang, "snippetDigest")}: <span className="mono">{o.snippetDigest}</span>
            </p>
          ) : (
            <p className="muted">{t(lang, "snippetMissing")}</p>
          )}
        </div>
      ))}
    </section>
  );
}

function GraphScreen() {
  const { lang, packageText } = useApp();
  const { assets, evidence } = useProjectData();
  const windowed = useMemo(() => {
    if (packageText) {
      try {
        return graphWindow(graphFromCBOM(cbomFromPackage(packageText)), 40);
      } catch {
        /* fall through to assets */
      }
    }
    return graphWindow(graphFromAssets(assets.data ?? []), 40);
  }, [packageText, assets.data]);
  const model = windowed.view;
  const nodes: Node[] = model.nodes.map((n, i) => ({
    id: n.id,
    position: { x: n.kind === "file" ? 40 : 360, y: 40 + (i % 12) * 70 },
    data: { label: n.label },
  }));
  const edges: Edge[] = model.edges.map((e, i) => ({
    id: "e" + i,
    source: e.from,
    target: e.to,
  }));
  return (
    <>
      <h1>{t(lang, "graphTitle")}</h1>
      <p className="muted">{t(lang, "graphNote")}</p>
      <LoadState pending={assets.isPending} error={assets.isError} />
      {evidence.isError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
      {windowed.truncated ? <p>{t(lang, "graphWindow")}</p> : null}
      {model.edges.length === 0 ? <p>{t(lang, "graphEmpty")}</p> : null}
      <div className="graph-canvas" tabIndex={0}>
        <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false}>
          <Background />
        </ReactFlow>
      </div>
    </>
  );
}

function recFor(ruleId: string, lang: Lang): string {
  if (ruleId === "TR02102-1-MD5") return t(lang, "recMd5");
  if (ruleId === "TR02102-1-EC-CURVE-UNKNOWN") return t(lang, "recCurve");
  if (ruleId === "TR02102-1-EC-PARAMS") return t(lang, "recParams");
  return t(lang, "recSig");
}

function statusText(lang: Lang, status: string): string {
  return findingStatusLabel(lang, status);
}

function browserText(lang: Lang, browser: string): string {
  if (browser === "valid") return t(lang, "browserValid");
  if (browser === "invalid") return t(lang, "browserInvalid");
  if (browser === "unverified") return t(lang, "browserUnverified");
  return "";
}

function Findings() {
  const { lang, verified, packageText } = useApp();
  const { findings, assets, evidence } = useProjectData();
  const [sev, setSev] = useState("all");
  const [selected, setSelected] = useState("");
  const bodiesOK = !packageText || packageBodiesReadable(packageText);
  const evalInfo = packageText && bodiesOK ? safeEval(packageText) : null;
  const packaged = usePackageDecisions(packageText);
  const packageAccepted = (fp: string) => packaged.some((d) => d.kind === "risk-acceptance" && d.fingerprint === fp);
  const rows = (findings.data ?? []).filter((f) => sev === "all" || f.severity === sev);
  const current = (findings.data ?? []).find((f) => f.id === selected) ?? rows[0];
  const assetName = (id: string) => assets.data?.find((a) => a.id === id)?.name ?? id;
  const detail = evalInfo?.findings.find((f) => f.ruleId === current?.ruleId && f.assetRef === assets.data?.find((a) => a.id === current?.assetId)?.stableId);
  return (
    <>
      <h1>{t(lang, "findingsTitle")}</h1>
      <LoadState pending={findings.isPending} error={findings.isError} />
      {packageText && !bodiesOK ? <p>{t(lang, "packageUnreadable")}</p> : null}
      {evidence.isError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
      <div className="toolbar">
        <label>
          {t(lang, "filterSeverity")}
          <select value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="all">{t(lang, "all")}</option>
            <option value="critical">{t(lang, "sevCritical")}</option>
            <option value="high">{t(lang, "sevHigh")}</option>
            <option value="medium">{t(lang, "sevMedium")}</option>
            <option value="low">{t(lang, "sevLow")}</option>
            <option value="info">{t(lang, "sevInfo")}</option>
          </select>
        </label>
      </div>
      <div className="table-wrap" tabIndex={0}>
        <table>
          <thead>
            <tr>
              <th>{t(lang, "filterSeverity")}</th>
              <th>{t(lang, "status")}</th>
              <th>{t(lang, "rule")}</th>
              <th>{t(lang, "colAsset")}</th>
              <th>{t(lang, "location")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => {
              const acc = acceptanceView(f, verifiedForPackage(packageText, verified), packageAccepted(f.fingerprint));
              const asset = assets.data?.find((a) => a.id === f.assetId);
              return (
                <tr key={f.id} className={f.id === current?.id ? "selected" : undefined}>
                  <td>
                    <SeverityBadge severity={asSeverity(f.severity)} />
                  </td>
                  <td>
                    {t(lang, "serverSays")}: {statusText(lang, f.status)}
                    {acc.browser !== "none" ? " · " + browserText(lang, acc.browser) : ""}
                  </td>
                  <td>
                    <button type="button" className="rowlink nowrap" onClick={() => setSelected(f.id)}>
                      {f.ruleId}
                    </button>
                  </td>
                  <td className="nowrap">{assetName(f.assetId)}</td>
                  <td className="nowrap">{asset?.occurrences.map((l) => l.location + ":" + l.line).join(", ")}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {current ? (
        <section className="panel follow">
          <h2>{current.ruleId}</h2>
          <SeverityBadge severity={asSeverity(current.severity)} />
          <p>
            {t(lang, "colAsset")}: {assetName(current.assetId)}
          </p>
          <p>
            {t(lang, "location")}:{" "}
            {assets.data?.find((a) => a.id === current.assetId)?.occurrences.map((l) => l.location + ":" + l.line).join(", ") ||
              "—"}
          </p>
          {detail ? (
            <>
              <p>{detail.message}</p>
              <p className="muted">{t(lang, "sourceEnglish")}</p>
              <p>
                {t(lang, "source")}: {detail.source}
              </p>
            </>
          ) : null}
          <p>
            {t(lang, "status")}: {statusText(lang, current.status)}
            {acceptanceView(current, verifiedForPackage(packageText, verified), packageAccepted(current.fingerprint)).browser !== "none"
              ? " · " + browserText(lang, acceptanceView(current, verifiedForPackage(packageText, verified), packageAccepted(current.fingerprint)).browser)
              : ""}
          </p>
          <p>
            {t(lang, "assetDeadline")}: {current.deadline || t(lang, "noSourceDate")}
          </p>
          {!current.fingerprint ? <p>{t(lang, "unhashable")}</p> : null}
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
  const { lang, verified, packageText } = useApp();
  const { evidence } = useProjectData();
  const rows = usePackageDecisions(packageText);
  const checked = verifiedForPackage(packageText, verified);
  const results = checked?.ok === true && Array.isArray(checked.decisionResults) ? checked.decisionResults : [];
  return (
    <>
      <h1>{t(lang, "decisionsTitle")}</h1>
      <p className="muted">{t(lang, "noSign")}</p>
      {evidence.isError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
      {rows.length === 0 && !evidence.isError ? <p>{t(lang, "noDecisions")}</p> : null}
      {rows.map((r) => {
        const match = results.find((d) => d.fingerprint === r.fingerprint && d.kind === r.kind);
        const browser = !checked || checked.ok !== true ? "unverified" : match ? (match.valid ? "valid" : "invalid") : "unverified";
        return (
          <section className="panel follow" key={r.kind + r.fingerprint}>
            <h2>
              {r.kind} · {r.severity}
            </h2>
            <p className="mono">{r.id}</p>
            <p>
              {t(lang, "requester")}: {r.requester} · {t(lang, "issued")}: {r.issued} · {t(lang, "expires")}: {r.expires}
            </p>
            <p>
              {t(lang, "reason")}: {r.reason}
            </p>
            <p>
              {t(lang, "fourEyes")}: {r.approvals.length} {t(lang, "given")} — {r.approvals.join(", ")}
            </p>
            <p>{browserText(lang, browser)}</p>
            <p className="muted">{t(lang, "requestCmd")}</p>
            <CopyCmd command={requestCommand} />
            <p className="muted">{t(lang, "approveCmd")}</p>
            <CopyCmd command={approveCommand} />
            <p className="muted">{t(lang, "revokeCmd")}</p>
            <CopyCmd command={revokeCommand} />
          </section>
        );
      })}
    </>
  );
}

function History() {
  const { lang } = useApp();
  const { scans, history } = useProjectData();
  const two = (scans.data?.length ?? 0) >= 2;
  return (
    <>
      <h1>{t(lang, "historyTitle")}</h1>
      <p className="muted">{t(lang, "historyNote")}</p>
      <LoadState pending={scans.isPending || history.isPending} error={scans.isError || history.isError} />
      <div className="table-wrap" tabIndex={0}>
        <table>
          <thead>
            <tr>
              <th>{t(lang, "scanId")}</th>
              <th>{t(lang, "commit")}</th>
              <th>{t(lang, "cbomDigest")}</th>
              <th>{t(lang, "scannedAt")}</th>
            </tr>
          </thead>
          <tbody>
            {(scans.data ?? []).map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.id}</td>
                <td className="mono">{s.commit || "—"}</td>
                <td className="mono">{s.cbomDigest}</td>
                <td className="mono">{s.scannedAt}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!two ? <p>{t(lang, "historyNeedTwo")}</p> : null}
      {two && (history.data?.length ?? 0) === 0 ? <p>{t(lang, "historyEmpty")}</p> : null}
      {two ? (
        <div className="table-wrap" tabIndex={0}>
          <table>
            <thead>
              <tr>
                <th>{t(lang, "rule")}</th>
                <th>{t(lang, "fingerprint")}</th>
                <th>{t(lang, "status")}</th>
              </tr>
            </thead>
            <tbody>
              {(history.data ?? []).map((h) => (
                <tr key={h.id}>
                  <td>{h.ruleId}</td>
                  <td className="mono">{h.fingerprint}</td>
                  <td>{historyChangeLabel(lang, h.change)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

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
  const copy = merklePanelCopy(lang, path, merkleResult);
  const match = copy.roots === t(lang, "rootsMatch");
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
        {path.leafHash ? (
          <>
            {t(lang, "leafHash")}: <span className="mono">{path.leafHash}</span>
          </>
        ) : (
          copy.leaf
        )}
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
      <p>{copy.roots}</p>
    </section>
  );
}

function VerifyScreen() {
  const { lang, verified, setVerified, packageText } = useApp();
  const { evidence } = useProjectData();
  const [running, setRunning] = useState(false);
  const [raw, setRaw] = useState("");
  const [local, setLocal] = useState<VerifyResult | null>(verified);
  const [checkedText, setCheckedText] = useState(packageText);
  const [over, setOver] = useState(false);
  const [keys, setKeys] = useState<"f4" | "sample">("f4");
  const [usedKeys, setUsedKeys] = useState<"f4" | "sample" | "">("");

  async function run(text: string, keySet: "f4" | "sample" = keys) {
    setRunning(true);
    setUsedKeys(keySet);
    try {
      const result = await verifyPackage(text, keySet);
      const shown = verifiedForPackage(text, result) ?? result;
      setCheckedText(text);
      setLocal(shown);
      setVerified(shown);
      setRaw(JSON.stringify(result, null, 2));
    } catch (err) {
      const fail: VerifyResult = {
        ok: false,
        code: "empty",
        error: err instanceof Error ? err.message : String(err),
      };
      setCheckedText(text);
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
  const merkleResult = checks.find((c) => c.name === "merkle-inclusion")?.result ?? "unchecked";
  const decisionRows = local?.ok === true && Array.isArray(local.decisionResults) ? local.decisionResults : [];

  return (
    <>
      <h1>{t(lang, "verifyTitle")}</h1>
      <EvidenceSeal lang={lang} verified={verifiedForPackage(checkedText, local)} />
      {evidence.isError ? <p>{t(lang, "evidenceLoadError")}</p> : null}
      <label>
        {t(lang, "keySet")}{" "}
        <select value={keys} onChange={(e) => setKeys(e.target.value as "f4" | "sample")}>
          <option value="f4">{t(lang, "keySetF4")}</option>
          <option value="sample">{t(lang, "keySetSample")}</option>
        </select>
      </label>
      <p className="muted">{keys === "f4" ? t(lang, "trustF4") : t(lang, "trustSample")}</p>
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
      <div className="toolbar">
        <button
          type="button"
          className="btn"
          disabled={!packageText}
          onClick={() => void run(packageText, keys)}
        >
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
      {usedKeys === "sample" ? <p>{t(lang, "sampleNoWitness")}</p> : null}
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
              {c.result === "failed" ? <p>{humanError(c.code, lang, c.name)}</p> : null}
            </div>
          </li>
        ))}
      </ol>
      {failed ? (
        <p className="fail-banner">
          {t(lang, "checkExplain")}: {checkTitle(failed.name, lang)} — {humanError(failed.code, lang, failed.name)}
        </p>
      ) : null}
      {local && !local.ok && !failed ? <p>{humanError(local.code, lang)}</p> : null}
      {inclusion.length ? <MerklePath paths={inclusion} lang={lang} merkleResult={merkleResult} /> : null}
      {decisionRows.map((d) => (
        <p key={d.id}>
          <StatusMark result={d.valid ? "passed" : "failed"} lang={lang} /> {d.kind}
          {d.reason ? " — " + d.reason : ""}
        </p>
      ))}
      <details>
        <summary>{t(lang, "technical")}</summary>
        <pre className="tech" tabIndex={0}>
          {raw || "—"}
        </pre>
      </details>
    </>
  );
}

function safeEval(text: string) {
  try {
    return evaluationFromPackage(text);
  } catch {
    return null;
  }
}

const rootRoute = createRootRoute({ component: Shell });
const indexRoute = createRoute({ getParentRoute: () => rootRoute, path: "/", component: Overview });
const inventoryRoute = createRoute({ getParentRoute: () => rootRoute, path: "/inventory", component: Inventory });
const findingsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/findings", component: Findings });
const decisionsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/decisions", component: Decisions });
const verifyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/verify", component: VerifyScreen });
const timelineRoute = createRoute({ getParentRoute: () => rootRoute, path: "/timeline", component: Timeline });
const graphRoute = createRoute({ getParentRoute: () => rootRoute, path: "/graph", component: GraphScreen });
const historyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/history", component: History });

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
