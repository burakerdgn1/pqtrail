#!/usr/bin/env node
// pqtrail-scanner-jsts CLI: `scan <root> [--out file] [--include-generated]`.
// Writes a deterministic CycloneDX 1.7 BOM to stdout or --out. Skip counts go to
// stderr and into metadata.properties; file contents are never printed.

import fs from 'node:fs';
import { unsafeAPIWarningText } from './context.js';
import { scan, serializeBom } from './scan.js';

const USAGE = 'usage: pqtrail-scanner-jsts scan <root> [--out file] [--include-generated]';

export function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (cmd !== 'scan') {
    process.stderr.write(`${USAGE}\n`);
    return 2;
  }
  let root: string | undefined;
  let out: string | undefined;
  let includeGenerated = false;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a === '--out') {
      out = rest[++i];
      if (out === undefined) {
        process.stderr.write(`--out needs a file\n${USAGE}\n`);
        return 2;
      }
    } else if (a === '--include-generated') includeGenerated = true;
    else if (a.startsWith('-')) {
      process.stderr.write(`unknown option ${a}\n${USAGE}\n`);
      return 2;
    } else if (root === undefined) root = a;
    else {
      process.stderr.write(`unexpected argument ${a}\n${USAGE}\n`);
      return 2;
    }
  }
  if (root === undefined) {
    process.stderr.write(`${USAGE}\n`);
    return 2;
  }
  let result;
  try {
    result = scan(root, { includeGenerated });
  } catch (e) {
    process.stderr.write(`scan failed: ${(e as Error).message}\n`);
    return 1;
  }
  const json = serializeBom(result.bom);
  if (out !== undefined) fs.writeFileSync(out, json);
  else process.stdout.write(json);
  const s = result.skipped;
  process.stderr.write(
    `scanned ${result.fileCount} files; skipped: symlinks=${s.symlinks} tooLarge=${s.tooLarge} ` +
      `excludedDirs=${s.excludedDirs} excludedFiles=${s.excludedFiles} overFileCap=${s.overFileCap} ` +
      `overByteCap=${s.overByteCap} ` +
      `unreadable=${s.unreadable} tooDeep=${s.tooDeep} tooComplex=${s.tooComplex}\n`,
  );
  if (s.tooComplex > 0) {
    // In a fixed order, without file contents.
    for (const p of result.tooComplexPaths) process.stderr.write(`skipped (nested too deeply): ${JSON.stringify(p)}\n`);
  }
  for (const w of result.unsafeAPIs) process.stderr.write(`warning: ${unsafeAPIWarningText(w)}\n`);
  if (result.unsafeAPICount > result.unsafeAPIs.length) {
    process.stderr.write(`warning: ${result.unsafeAPICount - result.unsafeAPIs.length} more rejected API names are not listed individually\n`);
  }
  return 0;
}

process.exitCode = main(process.argv.slice(2));
