import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { MAX_FILE_BYTES, MAX_SKIPPED_PATHS } from '../src/files.js';
import { scan, serializeBom } from '../src/scan.js';
import { found, makeRepo, scanSource } from './helpers.js';

const HASH = "const crypto = require('crypto');\ncrypto.createHash('md5');\n";

type Prop = { name: string; value: string };

function metaProps(root: string, opts = {}): Prop[] {
  return JSON.parse(serializeBom(scan(root, opts).bom)).metadata.properties as Prop[];
}

function counts(props: Prop[]): Record<string, string> {
  const o: Record<string, string> = {};
  for (const p of props) if (p.name !== 'pqtrail:skipped.path') o[p.name] = p.value;
  return o;
}

function paths(props: Prop[]): string[] {
  return props.filter((p) => p.name === 'pqtrail:skipped.path').map((p) => p.value);
}

describe('constant evaluation cost (review O4)', () => {
  function doublingChain(steps: number, calls: number, seed: string): string {
    const lines = ["const crypto = require('crypto');", `const a0 = ${seed};`];
    for (let i = 1; i <= steps; i++) lines.push(`const a${i} = a${i - 1} + a${i - 1};`);
    for (let j = 0; j < calls; j++) lines.push(`crypto.createHash(a${steps});`);
    return `${lines.join('\n')}\n`;
  }

  it('a 40-step string doubling chain with 20 call sites is fast and unresolved', () => {
    const src = doublingChain(40, 20, "'x'");
    const t0 = Date.now();
    const one = scanSource(src);
    const two = scanSource(src);
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(one).toEqual(two);
    expect(one).toHaveLength(20);
    // 'x' doubled 40 times exceeds the string length cap: never guessed.
    for (const f of one) expect(f).toMatch(/ UNRESOLVED unresolved$/);
  });

  it('a 40-step numeric doubling chain with 20 call sites is fast and deterministic', () => {
    const src = doublingChain(40, 20, '1');
    const t0 = Date.now();
    const one = scanSource(src);
    const two = scanSource(src);
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(one).toEqual(two);
    expect(one).toHaveLength(20);
    // A number is not a valid hash name: unresolved either way, never a guess.
    for (const f of one) expect(f).toMatch(/ UNRESOLVED unresolved$/);
  });

  it('short chains still resolve through memoized constants', () => {
    const src =
      "const crypto = require('crypto');\nconst p = 'sha';\nconst q = p + '256';\nconst r = q;\n" +
      'crypto.createHash(r);\ncrypto.createHash(q);\n';
    expect(scanSource(src)).toEqual(['index.js:5 SHA-256 resolved', 'index.js:6 SHA-256 resolved']);
  });

  it('strings longer than the cap are unresolved', () => {
    const src = `const crypto = require('crypto');\nconst p = 'sha256' + '${'x'.repeat(300)}';\ncrypto.createHash(p);\n`;
    expect(scanSource(src)).toEqual(['index.js:3 UNRESOLVED unresolved']);
  });
});

describe('skip accounting in metadata.properties (review O3, D5)', () => {
  it('always emits every count, sorted, as decimal strings', () => {
    const props = metaProps(makeRepo({ 'a.js': HASH }));
    expect(props.map((p) => p.name)).toEqual([
      'pqtrail:filesScanned',
      'pqtrail:skipped.byteCap',
      'pqtrail:skipped.excludedDirs',
      'pqtrail:skipped.fileCap',
      'pqtrail:skipped.symlink',
      'pqtrail:skipped.tooLarge',
      'pqtrail:skipped.unreadable',
    ]);
    expect(counts(props)).toEqual({
      'pqtrail:filesScanned': '1',
      'pqtrail:skipped.byteCap': '0',
      'pqtrail:skipped.excludedDirs': '0',
      'pqtrail:skipped.fileCap': '0',
      'pqtrail:skipped.symlink': '0',
      'pqtrail:skipped.tooLarge': '0',
      'pqtrail:skipped.unreadable': '0',
    });
  });

  it('counts too-large files, symlinks and excluded directories and lists skipped paths', () => {
    const big = HASH + '//' + 'x'.repeat(MAX_FILE_BYTES) + '\n';
    const root = makeRepo({
      'src/big.js': big,
      'small.js': HASH,
      'node_modules/x/index.js': HASH,
      'vendor/v.js': HASH,
      'dist/d.js': HASH,
    });
    fs.symlinkSync(path.join(root, 'small.js'), path.join(root, 'link.js'));
    const props = metaProps(root);
    expect(counts(props)).toMatchObject({
      'pqtrail:filesScanned': '1',
      'pqtrail:skipped.tooLarge': '1',
      'pqtrail:skipped.symlink': '1',
      'pqtrail:skipped.excludedDirs': '3',
    });
    expect(paths(props)).toEqual(['src/big.js']);
    // Paths only, never contents.
    expect(JSON.stringify(props)).not.toMatch(/createHash|xxxx/);
  });

  it('counts the file cap and the total-bytes cap', () => {
    const root = makeRepo({ 'a.js': HASH, 'b.js': HASH, 'c.js': HASH, 'd.js': HASH });
    const fileCap = metaProps(root, { maxFiles: 2 });
    expect(counts(fileCap)).toMatchObject({ 'pqtrail:filesScanned': '2', 'pqtrail:skipped.fileCap': '2' });
    expect(paths(fileCap)).toEqual(['c.js', 'd.js']);

    const byteCap = metaProps(root, { maxTotalBytes: HASH.length * 3 - 1 });
    expect(counts(byteCap)).toMatchObject({ 'pqtrail:filesScanned': '2', 'pqtrail:skipped.byteCap': '2' });
    expect(paths(byteCap)).toEqual(['c.js', 'd.js']);
    expect(found(root, { maxTotalBytes: HASH.length * 3 - 1 }).map((t) => t.split(':')[0])).toEqual(['a.js', 'b.js']);
  });

  it('counts unreadable files', () => {
    if (process.getuid?.() === 0) return; // root can read anything
    const root = makeRepo({ 'a.js': HASH, 'secret.js': HASH });
    fs.chmodSync(path.join(root, 'secret.js'), 0o000);
    try {
      const props = metaProps(root);
      expect(counts(props)).toMatchObject({ 'pqtrail:filesScanned': '1', 'pqtrail:skipped.unreadable': '1' });
      expect(paths(props)).toEqual(['secret.js']);
    } finally {
      fs.chmodSync(path.join(root, 'secret.js'), 0o644);
    }
  });

  it('lists at most 50 skipped paths, alphabetically first, deterministically', () => {
    const files: Record<string, string> = { 'a.js': HASH };
    for (let i = 0; i < 120; i++) files[`f${String(i).padStart(3, '0')}.js`] = HASH;
    const root = makeRepo(files);
    const one = metaProps(root, { maxFiles: 1 });
    const two = metaProps(root, { maxFiles: 1 });
    expect(one).toEqual(two);
    expect(counts(one)['pqtrail:skipped.fileCap']).toBe('120');
    const p = paths(one);
    expect(p).toHaveLength(MAX_SKIPPED_PATHS);
    expect(p[0]).toBe('f000.js');
    expect(p[49]).toBe('f049.js');
    expect([...p].sort()).toEqual(p);
  });
});
