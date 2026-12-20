export type Milestone = {
  id: string;
  date: string;
  source: string;
  titleEn: string;
  titleDe: string;
};

/** Dates and sections from policy/bafin-am-11-2026 and BSI TR-02102-1. */
export const milestones: Milestone[] = [
  {
    id: "BAFIN-AM-M-ROADMAP",
    date: "2027-06-30",
    source: "BaFin AM 11/2026, 3.1 Abs. 2",
    titleEn: "First PQC roadmap approved by the management body",
    titleDe: "Erste PQC-Roadmap vom Leitungsorgan gebilligt",
  },
  {
    id: "BAFIN-AM-M-GOVERNANCE",
    date: "2027-12-31",
    source: "BaFin AM 11/2026, 3.1 Abs. 2",
    titleEn: "Governance in place",
    titleDe: "Governance eingerichtet",
  },
  {
    id: "BAFIN-AM-M-INVENTORY",
    date: "2028-12-31",
    source: "BaFin AM 11/2026, 3.3 Abs. 2",
    titleEn: "Complete cryptographic inventory",
    titleDe: "Vollständiges kryptographisches Inventar",
  },
  {
    id: "BAFIN-AM-M-THIRD-PARTY",
    date: "2028-12-31",
    source: "BaFin AM 11/2026, 3.7 Abs. 2",
    titleEn: "PQC migration plans from ICT third parties",
    titleDe: "PQC-Migrationspläne von IKT-Drittanbietern",
  },
  {
    id: "BAFIN-AM-M-RISK-ASSESSMENT",
    date: "2029-12-31",
    source: "BaFin AM 11/2026, 3.2 Abs. 2",
    titleEn: "Complete documented assessment of quantum risks",
    titleDe: "Vollständige dokumentierte Bewertung der Quantenrisiken",
  },
  {
    id: "BAFIN-AM-M-MIGRATION-PLAN",
    date: "2029-12-31",
    source: "BaFin AM 11/2026, 3.4 (Migrationsplanung und Kontinuität), Abs. 2",
    titleEn: "Detailed risk-prioritised migration plan",
    titleDe: "Detaillierter, risikopriorisierter Migrationsplan",
  },
  {
    id: "BAFIN-AM-M-PRIORITY-MIGRATION",
    date: "2030-12-31",
    source: "BaFin AM 11/2026, 3.4 (Priorisierung), Abs. 2",
    titleEn: "Especially critical systems migrated",
    titleDe: "Besonders kritische Systeme migriert",
  },
  {
    id: "BSI-TR02102-1-KEY-AGREE",
    date: "2031-12-31",
    source: "BSI TR-02102-1 2026-01, §2.1",
    titleEn: "Classical key agreement no longer recommended alone",
    titleDe: "Klassischer Schlüsselaustausch allein nicht mehr empfohlen",
  },
  {
    id: "BAFIN-AM-M-FULL-MIGRATION",
    date: "2035-12-31",
    source: "BaFin AM 11/2026, 3.4 (Priorisierung), Abs. 2",
    titleEn: "Migration of all remaining affected systems completed",
    titleDe: "Migration aller übrigen betroffenen Systeme abgeschlossen",
  },
  {
    id: "BSI-TR02102-1-CLASSIC-SIG",
    date: "2035-12-31",
    source: "BSI TR-02102-1 2026-01, §2.1, 5.3",
    titleEn: "Classical signatures no longer recommended",
    titleDe: "Klassische Signaturen nicht mehr empfohlen",
  },
];

export function datePos(date: string): string {
  const start = Date.UTC(2026, 0, 1);
  const end = Date.UTC(2035, 11, 31);
  const at = Date.parse(date + "T00:00:00Z");
  const pad = 6;
  const clamped = Number.isFinite(at) ? Math.min(end, Math.max(start, at)) : start;
  return pad + ((clamped - start) / (end - start)) * (100 - 2 * pad) + "%";
}

export function tickLabel(date: string): string {
  return date.slice(5);
}

/** Band layout contract. CSS in app.css follows these rem/px values. */
export const bandLayout = {
  tickMinPx: 24,
  rowPitchRem: 2.25,
  tickOriginRem: 1.3,
  sameDateMaxAbsOffsetRem: 0.55,
  sameDateSpreadRem: 0.5,
  threatLabel: "above-ticks" as const,
};

export function tickRow(date: string, id: string): 0 | 1 | 2 {
  const idx = milestones.findIndex((m) => m.id === id);
  if (idx < 0) {
    return 0;
  }
  const same = milestones.filter((m) => m.date === date);
  if (same.length >= 2) {
    const i = same.findIndex((m) => m.id === id);
    return i <= 0 ? 0 : 2;
  }
  return (idx % 3) as 0 | 1 | 2;
}

export function tickOffset(date: string, id: string): number {
  const same = milestones.filter((m) => m.date === date);
  const i = same.findIndex((m) => m.id === id);
  if (same.length < 2 || i < 0) {
    return 0;
  }
  const spread = bandLayout.sameDateSpreadRem;
  if (date >= "2035-12-31") {
    return -spread * (same.length - 1 - i);
  }
  return (i - (same.length - 1) / 2) * spread;
}
