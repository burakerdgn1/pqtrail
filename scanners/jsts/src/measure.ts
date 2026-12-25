#!/usr/bin/env node
// Corpus measurement (docs/plan/F1.md S2, ADR 0008).
//
//   node dist/measure.js --corpus ../../corpus/jsts --min-recall 0.90 --min-precision 0.95 [--json out.json]
//
// Every example folder is scanned as its own root. Occurrences are compared as
// multisets of (location, line, name, primitive, resolution) tuples.
//
// Category heuristic (by folder name, checked in this order):
//   "fp-" or "mixed"                                  -> fp-traps
//   "hard-"                                           -> hard-cases
//   "webcrypto"                                       -> webcrypto
//   "jose" | "jsonwebtoken" | "forge" | "noble" | "bcrypt" -> libraries
//   anything else                                     -> node:crypto

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { scan } from './scan.js';

export type Category = 'node:crypto' | 'webcrypto' | 'libraries' | 'hard-cases' | 'fp-traps';
export const CATEGORIES: Category[] = ['node:crypto', 'webcrypto', 'libraries', 'hard-cases', 'fp-traps'];

export function categoryOf(folder: string): Category {
  const n = folder.toLowerCase();
  if (/(^|-)fp-/.test(n) || n.includes('mixed')) return 'fp-traps';
  if (n.includes('hard-')) return 'hard-cases';
  if (n.includes('webcrypto')) return 'webcrypto';
  if (/jose|jsonwebtoken|forge|noble|bcrypt/.test(n)) return 'libraries';
  return 'node:crypto';
}

export interface Counts {
  tp: number;
  fp: number;
  fn: number;
  found: number;
  foundUnresolved: number;
  expectedUnresolved: number;
  expectedUnresolvedFound: number;
}

export interface ExampleResult extends Counts {
  example: string;
  category: Category;
  falsePositives: string[];
  falseNegatives: string[];
}

export interface Metrics extends Counts {
  precision: number;
  recall: number;
  unresolvedRate: number;
}

export interface MeasureReport {
  examples: ExampleResult[];
  total: Metrics;
  byCategory: Record<Category, Metrics>;
}

interface BomLike {
  components?: {
    type?: string;
    name?: string;
    cryptoProperties?: {
      assetType?: string;
      algorithmProperties?: { primitive?: string };
      protocolProperties?: { type?: string; version?: string; cipherSuites?: { name: string }[] };
    };
    properties?: { name: string; value: string }[];
    evidence?: { occurrences?: { location: string; line: number }[] };
  }[];
}

/** Occurrence tuples of a BOM, as "location|line|name|primitive|resolution". */
export function tuples(bom: BomLike): string[] {
  const out: string[] = [];
  for (const c of bom.components ?? []) {
    if (c.type !== 'cryptographic-asset') continue;
    const res = c.properties?.find((p) => p.name === 'pqtrail:resolution')?.value ?? '';
    // As internal/measure/items.go: a protocol is "tls <version>", and every suite counts.
    const protocol = c.cryptoProperties?.assetType === 'protocol' ? (c.cryptoProperties.protocolProperties ?? {}) : undefined;
    const version = protocol?.version ?? '';
    const items: [string | undefined, string][] = protocol
      ? [[`${protocol.type ?? ''} ${version}`.trim(), ''], ...(protocol.cipherSuites ?? []).map((s): [string, string] => [s.name, version])]
      : [[c.name, c.cryptoProperties?.algorithmProperties?.primitive ?? '']];
    for (const o of c.evidence?.occurrences ?? []) {
      for (const [name, prim] of items) out.push([o.location, o.line, name, prim, res].join('|'));
    }
  }
  return out.sort();
}

function zero(): Counts {
  return { tp: 0, fp: 0, fn: 0, found: 0, foundUnresolved: 0, expectedUnresolved: 0, expectedUnresolvedFound: 0 };
}

function add(a: Counts, b: Counts): void {
  a.tp += b.tp;
  a.fp += b.fp;
  a.fn += b.fn;
  a.found += b.found;
  a.foundUnresolved += b.foundUnresolved;
  a.expectedUnresolved += b.expectedUnresolved;
  a.expectedUnresolvedFound += b.expectedUnresolvedFound;
}

function metrics(c: Counts): Metrics {
  return {
    ...c,
    precision: c.tp + c.fp === 0 ? 1 : c.tp / (c.tp + c.fp),
    recall: c.tp + c.fn === 0 ? 1 : c.tp / (c.tp + c.fn),
    unresolvedRate: c.found === 0 ? 0 : c.foundUnresolved / c.found,
  };
}

const isUnresolved = (t: string): boolean => t.endsWith('|unresolved');

export function compare(expected: string[], found: string[]): Omit<ExampleResult, 'example' | 'category'> {
  const remaining = new Map<string, number>();
  for (const t of expected) remaining.set(t, (remaining.get(t) ?? 0) + 1);
  const falsePositives: string[] = [];
  let tp = 0;
  let expectedUnresolvedFound = 0;
  for (const t of found) {
    const n = remaining.get(t) ?? 0;
    if (n > 0) {
      remaining.set(t, n - 1);
      tp++;
      if (isUnresolved(t)) expectedUnresolvedFound++;
    } else falsePositives.push(t);
  }
  const falseNegatives: string[] = [];
  for (const [t, n] of remaining) for (let i = 0; i < n; i++) falseNegatives.push(t);
  falseNegatives.sort();
  return {
    tp,
    fp: falsePositives.length,
    fn: falseNegatives.length,
    found: found.length,
    foundUnresolved: found.filter(isUnresolved).length,
    expectedUnresolved: expected.filter(isUnresolved).length,
    expectedUnresolvedFound,
    falsePositives,
    falseNegatives,
  };
}

export function measureCorpus(corpusDir: string): MeasureReport {
  const dirs = fs
    .readdirSync(corpusDir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && /^\d{3}-/.test(e.name))
    .map((e) => e.name)
    .sort();
  const examples: ExampleResult[] = [];
  const total = zero();
  const cats = Object.fromEntries(CATEGORIES.map((c) => [c, zero()])) as Record<Category, Counts>;
  for (const d of dirs) {
    const abs = path.join(corpusDir, d);
    const expected = tuples(JSON.parse(fs.readFileSync(path.join(abs, 'expected.cbom.json'), 'utf8')) as BomLike);
    const found = tuples(scan(abs).bom as BomLike);
    const r: ExampleResult = { example: d, category: categoryOf(d), ...compare(expected, found) };
    examples.push(r);
    add(total, r);
    add(cats[r.category], r);
  }
  const byCategory = Object.fromEntries(CATEGORIES.map((c) => [c, metrics(cats[c])])) as Record<Category, Metrics>;
  return { examples, total: metrics(total), byCategory };
}

function fmt(m: Metrics): string {
  return (
    `TP=${m.tp} FP=${m.fp} FN=${m.fn} precision=${m.precision.toFixed(4)} recall=${m.recall.toFixed(4)} ` +
    `unresolvedRate=${m.unresolvedRate.toFixed(4)} (${m.foundUnresolved}/${m.found}) ` +
    `expectedUnresolvedFound=${m.expectedUnresolvedFound}/${m.expectedUnresolved}`
  );
}

export function main(argv: string[]): number {
  let corpus: string | undefined;
  let minRecall = 0.9;
  let minPrecision = 0.95;
  let jsonOut: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--corpus') corpus = argv[++i];
    else if (a === '--min-recall') minRecall = Number(argv[++i]);
    else if (a === '--min-precision') minPrecision = Number(argv[++i]);
    else if (a === '--json') jsonOut = argv[++i];
    else {
      process.stderr.write(`unknown argument ${a}\n`);
      return 2;
    }
  }
  if (!corpus || Number.isNaN(minRecall) || Number.isNaN(minPrecision)) {
    process.stderr.write('usage: measure --corpus <dir> [--min-recall 0.90] [--min-precision 0.95] [--json out.json]\n');
    return 2;
  }
  const report = measureCorpus(corpus);
  for (const ex of report.examples) {
    if (ex.fp === 0 && ex.fn === 0) continue;
    console.log(`MISMATCH ${ex.example}`);
    for (const t of ex.falsePositives) console.log(`  FP ${t}`);
    for (const t of ex.falseNegatives) console.log(`  FN ${t}`);
  }
  for (const c of CATEGORIES) console.log(`category ${c.padEnd(11)} ${fmt(report.byCategory[c])}`);
  console.log(`TOTAL ${fmt(report.total)}`);
  if (jsonOut) fs.writeFileSync(jsonOut, `${JSON.stringify(report, null, 2)}\n`);
  const ok = report.total.recall >= minRecall && report.total.precision >= minPrecision;
  console.log(ok ? `PASS (min recall ${minRecall}, min precision ${minPrecision})` : `FAIL (min recall ${minRecall}, min precision ${minPrecision})`);
  return ok ? 0 : 1;
}

/** True when argv[1] is this module's path, including a symlink to the real file. */
function scriptPathMatches(script: string | undefined, metaUrl: string): boolean {
  if (script === undefined || script === '' || script.startsWith('-')) return false;
  try {
    const resolved = path.resolve(script);
    const candidates = [resolved];
    try {
      candidates.push(fs.realpathSync(resolved));
    } catch {
      // Keep the resolved path when the file cannot be realpath'd.
    }
    return candidates.some((p) => metaUrl === pathToFileURL(p).href);
  } catch {
    return false;
  }
}

/** True when this module is the process entry, even if argv is missing or mangled. */
function isCliEntry(argv: readonly string[], metaUrl: string, metaMain: boolean): boolean {
  return metaMain || scriptPathMatches(argv[1], metaUrl);
}

/** Arguments after the script path, or after argv[0] when the script path was dropped. */
function cliArgs(argv: readonly string[], metaUrl: string): string[] {
  if (scriptPathMatches(argv[1], metaUrl)) return argv.slice(2);
  return argv.slice(1).filter((a): a is string => typeof a === 'string' && a !== '');
}

if (isCliEntry(process.argv, import.meta.url, import.meta.main)) {
  const args = cliArgs(process.argv, import.meta.url);
  if (args.length === 0) {
    process.stderr.write(
      'measure: process.argv is missing or unusable\nusage: measure --corpus <dir> [--min-recall 0.90] [--min-precision 0.95] [--json out.json]\n',
    );
    process.exitCode = 2;
  } else {
    process.exitCode = main(args);
  }
}
