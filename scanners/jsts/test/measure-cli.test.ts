import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { main } from '../src/measure.js';

const SCANNER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST = path.join(SCANNER, 'dist', 'measure.js');
const CORPUS = path.resolve(SCANNER, '..', '..', 'corpus', 'jsts');

function printedTotal(stdout: string): boolean {
  return stdout.split('\n').some((line) => line.startsWith('TOTAL '));
}

function runCli(extraNodeArgs: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(
    process.execPath,
    [...extraNodeArgs, DIST, '--corpus', CORPUS, '--min-recall', '0.90', '--min-precision', '0.95'],
    { encoding: 'utf8', cwd: SCANNER },
  );
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function expectNoSilentSuccess(r: { status: number | null; stdout: string; stderr: string }): void {
  const total = printedTotal(r.stdout);
  expect(
    total || (r.status !== 0 && r.status !== null),
    `silent success is not acceptable: status=${String(r.status)} stdout=${JSON.stringify(r.stdout)} stderr=${JSON.stringify(r.stderr)}`,
  ).toBe(true);
  expect(r.status === 0 && !total).toBe(false);
}

describe('measure CLI entry', () => {
  it('prints TOTAL on a normal CLI invocation with a corpus', () => {
    expect(fs.existsSync(DIST), 'build dist/measure.js with tsc before this test').toBe(true);
    const r = runCli([]);
    expect(printedTotal(r.stdout), `stdout=${JSON.stringify(r.stdout)} stderr=${JSON.stringify(r.stderr)}`).toBe(true);
    expect(r.status).toBe(0);
  });

  it('prints TOTAL when the CLI is invoked through a symlink to dist/measure.js', () => {
    expect(fs.existsSync(DIST), 'build dist/measure.js with tsc before this test').toBe(true);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqtrail-measure-link-'));
    const link = path.join(dir, 'measure.js');
    fs.symlinkSync(DIST, link);
    try {
      const r = spawnSync(
        process.execPath,
        [link, '--corpus', CORPUS, '--min-recall', '0.90', '--min-precision', '0.95'],
        { encoding: 'utf8', cwd: SCANNER },
      );
      const stdout = r.stdout ?? '';
      const stderr = r.stderr ?? '';
      expect(printedTotal(stdout), `stdout=${JSON.stringify(stdout)} stderr=${JSON.stringify(stderr)}`).toBe(true);
      expect(r.status).toBe(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not exit 0 without TOTAL when process.argv has no script path', () => {
    expect(fs.existsSync(DIST), 'build dist/measure.js with tsc before this test').toBe(true);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqtrail-measure-cli-'));
    const preload = path.join(dir, 'strip-argv.mjs');
    // Keep only the node binary, matching environments where argv[1] is missing.
    fs.writeFileSync(preload, 'process.argv.splice(1);\n');
    try {
      expectNoSilentSuccess(runCli(['--import', pathToFileURL(preload).href]));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not exit 0 without TOTAL when the script path is dropped and flags remain', () => {
    expect(fs.existsSync(DIST), 'build dist/measure.js with tsc before this test').toBe(true);
    // argv becomes [node, --corpus, ...]: argv[1] is a flag, not the script path.
    expectNoSilentSuccess(runCli(['--import', 'data:text/javascript,process.argv.splice(1,1)']));
  });

  it('keeps default thresholds at min recall 0.90 and min precision 0.95', () => {
    const lines: string[] = [];
    const orig = console.log;
    console.log = (...args: unknown[]) => {
      lines.push(args.map(String).join(' '));
    };
    try {
      const code = main(['--corpus', CORPUS]);
      expect(code === 0 || code === 1).toBe(true);
      expect(lines.some((l) => l.startsWith('TOTAL '))).toBe(true);
      expect(lines.some((l) => l === 'PASS (min recall 0.9, min precision 0.95)' || l === 'FAIL (min recall 0.9, min precision 0.95)')).toBe(
        true,
      );
    } finally {
      console.log = orig;
    }
  });
});
