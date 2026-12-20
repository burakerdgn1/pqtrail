import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll } from 'vitest';
import { scan, type ScanOptions } from '../src/scan.js';

const created: string[] = [];

afterAll(() => {
  for (const d of created) fs.rmSync(d, { recursive: true, force: true });
});

/** Writes a throw-away repository into the OS temp directory. */
export function makeRepo(files: Record<string, string>, name = 'repo'): string {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pqtrail-jsts-'));
  created.push(base);
  const root = path.join(base, name);
  fs.mkdirSync(root);
  for (const [rel, text] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text);
  }
  return root;
}

/** "file:line name resolution" for every occurrence, sorted. */
export function found(root: string, opts: ScanOptions = {}): string[] {
  return scan(root, opts)
    .findings.map((f) => `${f.location}:${f.line} ${f.asset.name} ${f.asset.resolution}`)
    .sort();
}

/** Scans a single-file repository. */
export function scanSource(src: string, file = 'index.js'): string[] {
  return found(makeRepo({ [file]: src }));
}
