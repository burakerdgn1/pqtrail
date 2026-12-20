// Safe source collection for an untrusted repository (threat model S1).
// - never follows symbolic links (files or directories are skipped, and files are
//   opened with O_NOFOLLOW so a swap between lstat and open is also refused)
// - skips files larger than MAX_FILE_BYTES, stops after MAX_FILES files and after
//   MAX_TOTAL_BYTES bytes in total; every skip is counted (and, for size / cap /
//   unreadable skips, its relative path is kept) so it can be reported in the BOM
// - skips dependency / generated folders and *.d.ts, *.min.js
// Nothing here executes or interprets file contents.

import fs from 'node:fs';
import path from 'node:path';

export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_FILES = 20000;
export const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
/** At most this many skipped paths are reported (the alphabetically first ones). */
export const MAX_SKIPPED_PATHS = 50;
const MAX_DEPTH = 64;

const SOURCE_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const ALWAYS_SKIP_DIRS = new Set(['node_modules', '.git', 'coverage', 'vendor']);
const GENERATED_DIRS = new Set(['dist', 'build', 'out']);

export interface CollectOptions {
  includeGenerated?: boolean;
  maxFileBytes?: number;
  maxFiles?: number;
  maxTotalBytes?: number;
}

export interface SkipStats {
  symlinks: number;
  tooLarge: number;
  excludedDirs: number;
  excludedFiles: number;
  overFileCap: number;
  /** Files skipped because the total-bytes cap was reached. */
  overByteCap: number;
  unreadable: number;
  tooDeep: number;
  /** Files whose code is nested too deeply to be analyzed (see program.ts). */
  tooComplex: number;
}

export interface SourceFile {
  /** Path relative to the scan root, '/'-separated. */
  rel: string;
  /** Absolute path ('/'-separated). */
  abs: string;
  text: string;
}

export interface CollectResult {
  root: string;
  files: SourceFile[];
  skipped: SkipStats;
  /**
   * Relative paths of files skipped for size, unreadability or a cap: sorted, at
   * most MAX_SKIPPED_PATHS. Paths only, never contents.
   */
  skippedPaths: string[];
}

/** `paths` plus more skipped paths, in the form CollectResult reports them. */
export function mergeSkippedPaths(paths: readonly string[], more: readonly string[]): string[] {
  const sample = new PathSample();
  for (const p of [...paths, ...more]) sample.add(p);
  return sample.result();
}

/** Keeps the alphabetically first MAX_SKIPPED_PATHS paths in bounded memory. */
class PathSample {
  private items: string[] = [];
  add(p: string): void {
    this.items.push(p);
    if (this.items.length > MAX_SKIPPED_PATHS * 20) this.compact();
  }
  private compact(): void {
    this.items = [...new Set(this.items)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).slice(0, MAX_SKIPPED_PATHS);
  }
  result(): string[] {
    this.compact();
    return this.items;
  }
}

function isDeclarationFile(name: string): boolean {
  return /\.d\.[cm]?ts$/.test(name) || /\.d\.[^.]+\.ts$/.test(name);
}

function isMinified(name: string): boolean {
  return /\.min\.[cm]?js$/.test(name);
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

type ReadOutcome = { text: string; bytes: number } | 'tooLarge' | 'overByteCap' | 'unreadable' | 'symlink';

/** Reads a regular file without following links; a skip reason if refused. */
function readNoFollow(abs: string, maxBytes: number, bytesLeft: number): ReadOutcome {
  let fd: number | undefined;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    fd = fs.openSync(abs, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return 'unreadable';
    if (st.size > maxBytes) return 'tooLarge';
    if (st.size > bytesLeft) return 'overByteCap';
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    return { text: buf.subarray(0, off).toString('utf8'), bytes: off };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === 'ELOOP' || code === 'EMLINK' ? 'symlink' : 'unreadable';
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

export function collectSources(rootArg: string, opts: CollectOptions = {}): CollectResult {
  const maxBytes = opts.maxFileBytes ?? MAX_FILE_BYTES;
  const maxFiles = opts.maxFiles ?? MAX_FILES;
  let bytesLeft = opts.maxTotalBytes ?? MAX_TOTAL_BYTES;
  const root = path.resolve(rootArg);
  const rootStat = fs.statSync(root);
  if (!rootStat.isDirectory()) throw new Error(`scan root is not a directory: ${rootArg}`);

  const stats: SkipStats = {
    symlinks: 0,
    tooLarge: 0,
    excludedDirs: 0,
    excludedFiles: 0,
    overFileCap: 0,
    overByteCap: 0,
    unreadable: 0,
    tooDeep: 0,
    tooComplex: 0,
  };
  const files: SourceFile[] = [];
  const skippedPaths = new PathSample();

  // Iterative DFS with sorted entries so the visiting order (and the file cap) is
  // deterministic across platforms.
  const stack: { abs: string; rel: string; depth: number }[] = [{ abs: root, rel: '', depth: 0 }];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir.abs, { withFileTypes: true });
    } catch {
      stats.unreadable++;
      skippedPaths.add(dir.rel === '' ? '.' : dir.rel);
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const subdirs: { abs: string; rel: string; depth: number }[] = [];
    for (const e of entries) {
      const abs = path.join(dir.abs, e.name);
      const rel = dir.rel ? `${dir.rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) {
        stats.symlinks++;
        continue;
      }
      if (e.isDirectory()) {
        if (ALWAYS_SKIP_DIRS.has(e.name) || (!opts.includeGenerated && GENERATED_DIRS.has(e.name))) {
          stats.excludedDirs++;
          continue;
        }
        if (dir.depth + 1 > MAX_DEPTH) {
          stats.tooDeep++;
          continue;
        }
        subdirs.push({ abs, rel, depth: dir.depth + 1 });
        continue;
      }
      if (!e.isFile()) continue;
      if (!SOURCE_EXT.has(path.extname(e.name))) continue;
      if (isDeclarationFile(e.name) || (!opts.includeGenerated && isMinified(e.name))) {
        stats.excludedFiles++;
        continue;
      }
      if (files.length >= maxFiles) {
        stats.overFileCap++;
        skippedPaths.add(rel);
        continue;
      }
      const r = readNoFollow(abs, maxBytes, bytesLeft);
      if (r === 'symlink') {
        stats.symlinks++;
        continue;
      }
      if (typeof r === 'string') {
        if (r === 'tooLarge') stats.tooLarge++;
        else if (r === 'overByteCap') stats.overByteCap++;
        else stats.unreadable++;
        skippedPaths.add(rel);
        continue;
      }
      bytesLeft -= r.bytes;
      files.push({ rel, abs: toPosix(abs), text: r.text });
    }
    // Push in reverse so that the alphabetically first subdirectory is visited first.
    for (let i = subdirs.length - 1; i >= 0; i--) stack.push(subdirs[i]!);
  }
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { root, files, skipped: stats, skippedPaths: skippedPaths.result() };
}
