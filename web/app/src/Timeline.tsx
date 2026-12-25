import { useState } from "react";
import type { AssetItem, FindingItem } from "./api";
import { laneMatches, listsMatch } from "./compare";
import { t } from "./i18n";
import { bandLayout, datePos, milestones, tickOffset, tickRow } from "./milestones";
import { moscaBars, moscaDefaults, moscaFor } from "./mosca";
import { sealState, ServerData } from "./Seal";
import { useApp } from "./state";
import { warningNote } from "./verify";

function yearPos(year: number): string {
  return datePos(year + "-01-01");
}

export function Timeline({
  assets,
  findings,
  pending,
  error,
}: {
  assets: AssetItem[];
  findings: FindingItem[];
  pending: boolean;
  error: boolean;
}) {
  const { lang, verified, rows } = useApp();
  const years = [2026, 2027, 2028, 2029, 2030, 2031, 2032, 2033, 2034, 2035];
  const [active, setActive] = useState(milestones[0]?.id ?? "");
  const seal = sealState(verified);
  // The lanes are API data. They are verified only when they equal the verified package.
  const state = seal === "verified" && !listsMatch(rows, assets, findings) ? "unverified" : seal;
  const findingByAsset = new Map<string, FindingItem[]>();
  for (const f of findings) {
    const list = findingByAsset.get(f.assetId) ?? [];
    list.push(f);
    findingByAsset.set(f.assetId, list);
  }
  const sourceText =
    state === "verified" ? t(lang, "verified") : state === "failed" ? t(lang, "verifyFailed") : t(lang, "serverData");
  return (
    <div className={"timeline-screen timeline-" + state}>
      <h1>{t(lang, "timelineTitle")}</h1>
      <p className={"timeline-source timeline-source-" + state}>
        <span className="timeline-source-mark" aria-hidden="true">
          {state === "verified" ? "▣" : state === "failed" ? "×" : "○"}
        </span>
        {t(lang, "timelineSource")}: {sourceText}
        {state === "verified" ? warningNote(verified, lang) : ""}
      </p>
      <p className="muted">{t(lang, "timelineNote")}</p>
      {pending ? <p>{t(lang, "loading")}</p> : null}
      {error ? <p>{t(lang, "loadError")}</p> : null}
      <div className="band">
        <div className="band-scroll">
        <div
          className="band-track"
          style={{
            ["--tick-origin" as string]: bandLayout.tickOriginRem + "rem",
            ["--tick-row-pitch" as string]: bandLayout.rowPitchRem + "rem",
          }}
        >
          {years.map((y) => (
            <span
              className={
                "band-year" +
                (y === 2026 || y === 2035
                  ? ""
                  : y === 2030
                    ? " band-year-threat"
                    : milestones.some((m) => m.date.startsWith(String(y)))
                      ? " band-year-mid"
                      : " band-year-minor")
              }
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
          {milestones.map((m, i) => {
            const shift = tickOffset(m.date, m.id);
            const row = tickRow(m.date, m.id);
            return (
              <button
                type="button"
                className={
                  "band-tick" +
                  (m.id === active ? " on" : "") +
                  (row === 1 ? " band-tick-mid" : row === 2 ? " band-tick-low" : "")
                }
                key={m.id}
                style={{ left: "calc(" + datePos(m.date) + " + " + shift + "rem)" }}
                onClick={() => setActive(m.id)}
                aria-pressed={m.id === active}
                aria-label={String(i + 1).padStart(2, "0") + " " + m.date + " " + m.source}
              >
                <span className="band-tick-num">{String(i + 1).padStart(2, "0")}</span>
              </button>
            );
          })}
        </div>
        </div>
        <ol className="band-legend" aria-label={t(lang, "bandLink")}>
          {milestones.map((m, i) => (
            <li key={m.id} className={m.id === active ? "on" : undefined}>
              <button type="button" className="band-row" onClick={() => setActive(m.id)}>
                <span className="band-num">{String(i + 1).padStart(2, "0")}</span>
                <span className="mono">{m.date}</span>
                <span>{m.source}</span>
                <span>{lang === "de" ? m.titleDe : m.titleEn}</span>
              </button>
            </li>
          ))}
        </ol>
      </div>
      <ol className="asset-lanes">
        {assets.map((a) => {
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
                {laneMatches(rows, a, related, assets) ? null : <ServerData lang={lang} />}
              </div>
              <div className="lane-track">
                {milestones.map((m) => (
                  <span
                    key={m.id}
                    className={"lane-mark" + (m.id === active ? " on" : "")}
                    style={{ left: datePos(m.date) }}
                  />
                ))}
                <span className="lane-threat" style={{ left: yearPos(moscaDefaults.threatYear) }} />
                <span className={"lane-dot" + (!deadline ? " now" : "")} style={{ left: yearPos(year) }} />
              </div>
              {bars && mosca ? (
                <div className="mosca">
                  <p className="mosca-compare">
                    {t(lang, "moscaCompare")}: {mosca.x} + {mosca.y} = {bars.need}{" "}
                    {mosca.atRisk ? ">" : "≤"} {bars.have} ·{" "}
                    {mosca.atRisk ? t(lang, "moscaAtRiskLine") : t(lang, "moscaClearLine")}
                  </p>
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
    </div>
  );
}
