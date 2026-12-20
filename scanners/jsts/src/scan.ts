// Scan orchestration and CycloneDX 1.7 BOM assembly (docs/plan/F1.md S1).

import { createHash } from 'node:crypto';
import path from 'node:path';
import ts from 'typescript';
import { unresolved, type AlgorithmProperties, type Asset, type ProtocolProperties } from './algorithms.js';
import { Analyzer } from './analyzer.js';
import { detect, type Detection } from './apis.js';
import { isUnsafeAPIToken, MAX_UNSAFE_API_WARNINGS, occurrenceContext, unsafeAPIValue, type UnsafeAPIWarning } from './context.js';
import { snippetHash } from './snippet.js';
import { collectSources, mergeSkippedPaths, type CollectOptions, type SkipStats, type SourceFile } from './files.js';
import { createProgram, MAX_AST_DEPTH, type ProgramResult } from './program.js';

export const TOOL_NAME = 'pqtrail-scanner-jsts';
export const TOOL_VERSION = '0.1.0';

export interface Occurrence {
  location: string;
  line: number;
  offset: number;
  symbol: string;
  /** API called here, then optional marker tokens (see context.ts). */
  additionalContext: string;
}

export interface Finding extends Occurrence {
  asset: Asset;
  api: string;
}

export interface ScanOptions extends CollectOptions {}

export interface ScanResult {
  bom: Bom;
  findings: Finding[];
  fileCount: number;
  skipped: SkipStats;
  skippedPaths: string[];
  /** The skipped files that are nested too deeply, sorted (at most MAX_SKIPPED_PATHS). */
  tooComplexPaths: string[];
  /** Rejected API names, the alphabetically first MAX_UNSAFE_API_WARNINGS. */
  unsafeAPIs: UnsafeAPIWarning[];
  /** How many distinct rejected API names were seen, including those not listed. */
  unsafeAPICount: number;
}

/** Scan coverage reported in metadata.properties (counts are always present). */
export interface Coverage {
  filesScanned: number;
  skipped: SkipStats;
  skippedPaths: string[];
  unsafeAPIs?: UnsafeAPIWarning[];
  unsafeAPICount?: number;
}

export type Property = { name: string; value: string };

export interface CryptoComponent {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  cryptoProperties:
    | { assetType: 'algorithm'; algorithmProperties: AlgorithmProperties }
    | { assetType: 'protocol'; protocolProperties: ProtocolProperties };
  evidence: { occurrences: Occurrence[] };
  properties: { name: string; value: string }[];
}

export interface FileComponent {
  type: 'file';
  'bom-ref': string;
  name: string;
}

export interface Bom {
  bomFormat: 'CycloneDX';
  specVersion: '1.7';
  version: 1;
  metadata: {
    tools: { components: { type: 'application'; name: string; version: string }[] };
    component: { type: 'application'; 'bom-ref': 'app:root'; name: string };
    properties?: Property[];
  };
  components: (FileComponent | CryptoComponent)[];
  dependencies: { ref: string; dependsOn: string[] }[];
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Callee text for `symbol`: `crypto.createHash`, `new SignJWT().setProtectedHeader`, `new EC`. */
function calleeText(call: ts.CallExpression | ts.NewExpression, sf: ts.SourceFile): string {
  const callee = call.expression;
  if (ts.isNewExpression(call)) return `new ${callee.getText(sf).replace(/\s+/g, '')}`;
  if (ts.isPropertyAccessExpression(callee)) {
    let head: ts.Expression = callee.expression;
    while (ts.isCallExpression(head) && ts.isPropertyAccessExpression(head.expression)) head = head.expression.expression;
    if (ts.isNewExpression(head)) {
      return `new ${head.expression.getText(sf).replace(/\s+/g, '')}().${callee.name.text}`;
    }
  }
  return callee.getText(sf).replace(/\s+/g, '');
}

const UNKNOWN_ASSET = (d: Detection): Detection => ({ api: d.api, assets: [unresolved('unknown')] });

/** The callee is one of several APIs chosen at run time. */
function detectCandidate(an: Analyzer, call: ts.CallExpression | ts.NewExpression): Detection | undefined {
  for (const o of an.candidateOrigins(call.expression)) {
    // TLS settings are read from the options; there is no algorithm to leave unresolved.
    if (o.mod === 'node:tls' || o.mod === 'node:https' || o.mod === 'node:http2') continue;
    const d = detect(an, o, an.argumentsOf(call.arguments), ts.isNewExpression(call));
    if (d) return UNKNOWN_ASSET(d);
  }
  return undefined;
}

/** Methods of the language that call the function they are given. */
const CALLERS = new Set(['forEach', 'map', 'flatMap', 'filter', 'reduce', 'then']);

function callsArgument(an: Analyzer, call: ts.CallExpression | ts.NewExpression): boolean {
  const c = call.expression;
  if (!ts.isPropertyAccessExpression(c)) return false;
  return CALLERS.has(c.name.text) || (an.isGlobal(c.expression, 'Reflect') && (c.name.text === 'apply' || c.name.text === 'construct'));
}

/** A crypto function given to such a method or to `Reflect.apply`. */
function detectPassed(an: Analyzer, arg: ts.Expression): Detection | undefined {
  if (!ts.isIdentifier(arg) && !ts.isPropertyAccessExpression(arg) && !ts.isElementAccessExpression(arg)) return undefined;
  const o = an.originOf(arg);
  const d = o && detect(an, o, [], false);
  // Random number generators have no algorithm to lose.
  return d && d.assets.some((a) => a.props.primitive !== 'drbg') ? UNKNOWN_ASSET(d) : undefined;
}

function originAPI(mod: string, path: string[]): string {
  return [mod, ...path].join('.');
}

function analyzeFile(an: Analyzer, sf: ts.SourceFile, rel: string): { findings: Finding[]; unsafe: UnsafeAPIWarning[] } {
  const out: Finding[] = [];
  const unsafe: UnsafeAPIWarning[] = [];
  const warn = (n: ts.Node, api: string): void => {
    const lc = sf.getLineAndCharacterOfPosition(n.getStart(sf));
    unsafe.push({ location: rel, line: lc.line + 1, column: lc.character + 1, api });
  };
  const report = (n: ts.CallExpression | ts.NewExpression, d: Detection): void => {
    if (isUnsafeAPIToken(d.api)) {
      warn(n, d.api);
      return;
    }
    const lc = sf.getLineAndCharacterOfPosition(n.getStart(sf));
    const symbol = calleeText(n, sf);
    const additionalContext = `${occurrenceContext(d.api, rel)} pqtrail:snippet=${snippetHash(n, sf)}`;
    for (const asset of d.assets) {
      out.push({ location: rel, line: lc.line + 1, offset: lc.character + 1, symbol, additionalContext, asset, api: d.api });
    }
  };
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      an.beginCallSite(n);
      const origin = an.originOf(n.expression);
      // A member name that cannot be one token is dropped, and the drop is reported.
      if (origin && isUnsafeAPIToken(originAPI(origin.mod, origin.path))) warn(n, originAPI(origin.mod, origin.path));
      else {
        const d = origin ? detect(an, origin, an.argumentsOf(n.arguments), ts.isNewExpression(n)) : detectCandidate(an, n);
        if (d) report(n, d);
      }
      // Elsewhere (util.promisify, a library) the function is followed or ignored.
      if (callsArgument(an, n)) {
        for (const a of n.arguments ?? []) {
          const passed = detectPassed(an, a);
          if (passed) report(n, passed);
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return { findings: out, unsafe };
}

/** Distinct warnings, sorted, capped at the number the BOM lists. */
function collectUnsafe(xs: UnsafeAPIWarning[]): { listed: UnsafeAPIWarning[]; count: number } {
  const byKey = new Map<string, UnsafeAPIWarning>();
  for (const w of xs) {
    const key = unsafeAPIValue(w);
    if (!byKey.has(key)) {
      const [location, line, column, api] = key.split('\t');
      byKey.set(key, { location: location!, line: Number(line), column: Number(column), api: api! });
    }
  }
  const all = [...byKey.values()].sort(
    (a, b) => cmp(a.location, b.location) || a.line - b.line || a.column - b.column || cmp(a.api, b.api),
  );
  return { listed: all.slice(0, MAX_UNSAFE_API_WARNINGS), count: all.length };
}

/** Minimal canonical JSON (sorted keys) for stable bom-ref hashing. */
function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort(cmp);
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(',')}}`;
}

/**
 * pqtrail:* coverage properties: every count is present (also "0"), followed by up to
 * MAX_SKIPPED_PATHS `pqtrail:skipped.path` entries; sorted by (name, value).
 */
export function coverageProperties(c: Coverage): Property[] {
  const s = c.skipped;
  const props: Property[] = [
    { name: 'pqtrail:filesScanned', value: String(c.filesScanned) },
    { name: 'pqtrail:skipped.byteCap', value: String(s.overByteCap) },
    { name: 'pqtrail:skipped.excludedDirs', value: String(s.excludedDirs) },
    { name: 'pqtrail:skipped.fileCap', value: String(s.overFileCap) },
    { name: 'pqtrail:skipped.symlink', value: String(s.symlinks) },
    { name: 'pqtrail:skipped.tooLarge', value: String(s.tooLarge) },
    { name: 'pqtrail:skipped.unreadable', value: String(s.unreadable) },
  ];
  // Only when it happened: older consumers know the seven counts above.
  if (s.tooComplex > 0) props.push({ name: 'pqtrail:skipped.tooComplex', value: String(s.tooComplex) });
  for (const p of c.skippedPaths) props.push({ name: 'pqtrail:skipped.path', value: p });
  if ((c.unsafeAPICount ?? 0) > 0) {
    props.push({ name: 'pqtrail:warning.unsafeApi.count', value: String(c.unsafeAPICount) });
    for (const w of c.unsafeAPIs ?? []) props.push({ name: 'pqtrail:warning.unsafeApi', value: unsafeAPIValue(w) });
  }
  return props.sort((a, b) => cmp(a.name, b.name) || cmp(a.value, b.value));
}

export function buildBom(rootName: string, findings: Finding[], coverage?: Coverage): Bom {
  interface Group {
    asset: Asset;
    cryptoProperties: CryptoComponent['cryptoProperties'];
    occ: Occurrence[];
    apis: Set<string>;
  }
  const groups = new Map<string, Group>();
  for (const f of findings) {
    const cryptoProperties: CryptoComponent['cryptoProperties'] = f.asset.protocol
      ? { assetType: 'protocol', protocolProperties: f.asset.protocol }
      : { assetType: 'algorithm', algorithmProperties: f.asset.props };
    const key = canonicalJson({ name: f.asset.name, cryptoProperties, resolution: f.asset.resolution });
    let g = groups.get(key);
    if (!g) {
      g = { asset: f.asset, cryptoProperties, occ: [], apis: new Set() };
      groups.set(key, g);
    }
    g.occ.push({
      location: f.location,
      line: f.line,
      offset: f.offset,
      symbol: f.symbol,
      additionalContext: f.additionalContext,
    });
    g.apis.add(f.api);
  }

  const cryptoComponents: CryptoComponent[] = [];
  const refsByFile = new Map<string, Set<string>>();
  for (const [key, g] of groups) {
    const ref = `crypto:${createHash('sha256').update(key).digest('hex').slice(0, 16)}`;
    g.occ.sort((a, b) => cmp(a.location, b.location) || a.line - b.line || a.offset - b.offset || cmp(a.symbol, b.symbol) || cmp(a.additionalContext, b.additionalContext));
    // Identical occurrences (same call, same asset) are kept once.
    const occ = g.occ.filter((o, i, arr) => i === 0 || canonicalJson(o) !== canonicalJson(arr[i - 1]));
    const properties: { name: string; value: string }[] = [{ name: 'pqtrail:resolution', value: g.asset.resolution }];
    for (const api of [...g.apis].sort(cmp)) properties.push({ name: 'pqtrail:api', value: api });
    if (g.asset.keySize !== undefined) properties.push({ name: 'pqtrail:keySize', value: g.asset.keySize });
    cryptoComponents.push({
      type: 'cryptographic-asset',
      'bom-ref': ref,
      name: g.asset.name,
      cryptoProperties: g.cryptoProperties,
      evidence: { occurrences: occ },
      properties,
    });
    for (const o of occ) {
      let s = refsByFile.get(o.location);
      if (!s) refsByFile.set(o.location, (s = new Set()));
      s.add(ref);
    }
  }
  cryptoComponents.sort((a, b) => cmp(a.name, b.name) || cmp(a['bom-ref'], b['bom-ref']));

  const files = [...refsByFile.keys()].sort(cmp);
  const fileComponents: FileComponent[] = files.map((f) => ({ type: 'file', 'bom-ref': `file:${f}`, name: f }));
  const dependencies: Bom['dependencies'] = [];
  if (files.length > 0) {
    dependencies.push({ ref: 'app:root', dependsOn: files.map((f) => `file:${f}`) });
    for (const f of files) dependencies.push({ ref: `file:${f}`, dependsOn: [...refsByFile.get(f)!].sort(cmp) });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    metadata: {
      tools: { components: [{ type: 'application', name: TOOL_NAME, version: TOOL_VERSION }] },
      component: { type: 'application', 'bom-ref': 'app:root', name: rootName },
      ...(coverage ? { properties: coverageProperties(coverage) } : {}),
    },
    components: [...fileComponents, ...cryptoComponents],
    dependencies,
  };
}

/**
 * Program and analyzer for all files. If the stack is smaller than usual, the files that
 * are nested most are set aside until the rest fits: one file never ends the scan.
 */
function prepare(files: SourceFile[]): { parsed: ProgramResult; an: Analyzer } {
  for (let maxDepth = MAX_AST_DEPTH; ; maxDepth = Math.floor(maxDepth / 2)) {
    try {
      const parsed = createProgram(files, maxDepth);
      return { parsed, an: new Analyzer(parsed.program) };
    } catch (e) {
      if (!(e instanceof RangeError) || maxDepth < 32) throw e;
    }
  }
}

export function scan(root: string, opts: ScanOptions = {}): ScanResult {
  const collected = collectSources(root, opts);
  const findings: Finding[] = [];
  const unsafe: UnsafeAPIWarning[] = [];
  const tooComplex: string[] = [];
  if (collected.files.length > 0) {
    const { parsed, an } = prepare(collected.files);
    for (const f of parsed.tooComplex) tooComplex.push(f.rel);
    for (const f of collected.files) {
      const sf = parsed.program.getSourceFile(f.abs);
      if (!sf) continue;
      try {
        const part = analyzeFile(an, sf, f.rel);
        findings.push(...part.findings);
        unsafe.push(...part.unsafe);
      } catch (e) {
        // Call stack exhausted below the nesting limit: this file only, never the scan.
        if (!(e instanceof RangeError)) throw e;
        tooComplex.push(f.rel);
      }
    }
  }
  const fileCount = collected.files.length - tooComplex.length;
  const skipped: SkipStats = { ...collected.skipped, tooComplex: tooComplex.length };
  const skippedPaths = mergeSkippedPaths(collected.skippedPaths, tooComplex);
  const rejected = collectUnsafe(unsafe);
  const bom = buildBom(path.basename(collected.root), findings, {
    filesScanned: fileCount,
    skipped,
    skippedPaths,
    unsafeAPIs: rejected.listed,
    unsafeAPICount: rejected.count,
  });
  return {
    bom,
    findings,
    fileCount,
    skipped,
    skippedPaths,
    tooComplexPaths: mergeSkippedPaths([], tooComplex),
    unsafeAPIs: rejected.listed,
    unsafeAPICount: rejected.count,
  };
}

export function serializeBom(bom: Bom): string {
  return `${JSON.stringify(bom, null, 2)}\n`;
}
