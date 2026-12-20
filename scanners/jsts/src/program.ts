// Builds the TypeScript program for the collected files, one file at a time, so that a
// file the compiler cannot handle is set aside instead of failing the whole scan.

import ts from 'typescript';
import type { SourceFile as InputFile } from './files.js';

/**
 * Files whose syntax tree is deeper than this are skipped. The compiler and the analyzer
 * are recursive: without a limit a few KB of nested brackets exhaust the stack. The
 * default stack of Node holds at least twice this depth for every kind of node.
 */
export const MAX_AST_DEPTH = 500;
/** Long sums of strings nest to the left and need little stack per level. */
const SUM_WEIGHT = 0.25;

/** Depth check with an explicit stack (never recursive itself). */
function tooDeep(sf: ts.SourceFile, limit: number): boolean {
  const stack: { n: ts.Node; depth: number }[] = [{ n: sf, depth: 0 }];
  for (let top = stack.pop(); top; top = stack.pop()) {
    const { n, depth } = top;
    if (depth > limit) return true;
    ts.forEachChild(n, (c) => void stack.push({ n: c, depth: depth + (ts.isBinaryExpression(n) && c === n.left ? SUM_WEIGHT : 1) }));
  }
  return false;
}

/** Parses one file; undefined if it is too deeply nested for the compiler or the analyzer. */
function parse(f: InputFile, target: ts.ScriptTarget, limit: number): ts.SourceFile | undefined {
  try {
    const sf = ts.createSourceFile(f.abs, f.text, target, true);
    return tooDeep(sf, limit) ? undefined : sf;
  } catch (e) {
    if (e instanceof RangeError) return undefined; // call stack exhausted by the parser
    throw e;
  }
}

export interface ProgramResult {
  program: ts.Program;
  /** Files that were set aside (not part of the program). */
  tooComplex: InputFile[];
}

export function createProgram(files: InputFile[], maxDepth = MAX_AST_DEPTH): ProgramResult {
  const target = ts.ScriptTarget.ES2023;
  const byPath = new Map<string, { text: string; sf: ts.SourceFile }>();
  const tooComplex: InputFile[] = [];
  for (const f of files) {
    const sf = parse(f, target, maxDepth);
    if (sf) byPath.set(f.abs, { text: f.text, sf });
    else tooComplex.push(f);
  }
  const dirs = new Set<string>();
  for (const abs of byPath.keys()) {
    let d = abs;
    for (;;) {
      const i = d.lastIndexOf('/');
      if (i <= 0) break;
      d = d.slice(0, i);
      if (dirs.has(d)) break;
      dirs.add(d);
    }
  }
  const options: ts.CompilerOptions = {
    allowJs: true,
    checkJs: false,
    noEmit: true,
    noLib: true,
    types: [],
    skipLibCheck: true,
    target,
    module: ts.ModuleKind.Preserve,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    resolveJsonModule: false,
    jsx: ts.JsxEmit.Preserve,
    maxNodeModuleJsDepth: 0,
    noResolve: false,
  };
  // The host only ever exposes the collected files: module resolution cannot reach
  // node_modules, symlinks, oversized files or anything outside the scan root.
  const host: ts.CompilerHost = {
    getSourceFile: (fileName) => byPath.get(fileName)?.sf,
    getDefaultLibFileName: () => '/__pqtrail_no_lib__.d.ts',
    writeFile: () => undefined,
    getCurrentDirectory: () => '/',
    getCanonicalFileName: (f) => f,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: (f) => byPath.has(f),
    readFile: (f) => byPath.get(f)?.text,
    directoryExists: (d) => dirs.has(d.replace(/\/$/, '')),
    getDirectories: () => [],
    realpath: (f) => f,
  };
  const program = ts.createProgram({ rootNames: [...byPath.keys()], options, host });
  return { program, tooComplex };
}
