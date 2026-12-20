import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { collectSources, MAX_FILE_BYTES } from '../src/files.js';
import { scan, serializeBom } from '../src/scan.js';
import { found, makeRepo } from './helpers.js';

const HASH = "const crypto = require('crypto');\ncrypto.createHash('md5');\n";

describe('file collection safety', () => {
  it('never follows symlinks (files or directories)', () => {
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'pqtrail-outside-'));
    try {
      fs.writeFileSync(path.join(outside, 'secret.js'), HASH);
      const root = makeRepo({ 'real.js': HASH });
      fs.symlinkSync(path.join(outside, 'secret.js'), path.join(root, 'link.js'));
      fs.symlinkSync(outside, path.join(root, 'linkdir'));
      const r = scan(root);
      expect(r.findings.map((f) => f.location)).toEqual(['real.js']);
      expect(r.skipped.symlinks).toBe(2);
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('skips files larger than 1 MiB', () => {
    const big = HASH + '//' + 'x'.repeat(MAX_FILE_BYTES) + '\n';
    const root = makeRepo({ 'big.js': big, 'small.js': HASH });
    const r = scan(root);
    expect(r.findings.map((f) => f.location)).toEqual(['small.js']);
    expect(r.skipped.tooLarge).toBe(1);
  });

  it('caps the number of files', () => {
    const root = makeRepo({ 'a.js': HASH, 'b.js': HASH, 'c.js': HASH });
    const r = collectSources(root, { maxFiles: 2 });
    expect(r.files.map((f) => f.rel)).toEqual(['a.js', 'b.js']);
    expect(r.skipped.overFileCap).toBe(1);
  });

  it('skips dependency and generated folders unless --include-generated', () => {
    const root = makeRepo({
      'src/a.ts': HASH,
      'node_modules/x/index.js': HASH,
      '.git/hooks/h.js': HASH,
      'dist/a.js': HASH,
      'build/b.js': HASH,
      'out/c.js': HASH,
      'coverage/d.js': HASH,
      'vendor/e.js': HASH,
      'lib/app.min.js': HASH,
      'types/x.d.ts': "declare module 'x';\n",
    });
    expect(found(root).map((t) => t.split(':')[0])).toEqual(['src/a.ts']);
    expect(found(root, { includeGenerated: true }).map((t) => t.split(':')[0])).toEqual([
      'build/b.js',
      'dist/a.js',
      'lib/app.min.js',
      'out/c.js',
      'src/a.ts',
    ]);
  });

  it('module resolution cannot reach files outside the collected set', () => {
    const root = makeRepo({
      'node_modules/cfg/index.js': "exports.H = 'sha256';\n",
      'index.js': "const { H } = require('cfg');\nrequire('crypto').createHash(H);\n",
    });
    expect(found(root)).toEqual(['index.js:2 UNRESOLVED unresolved']);
  });
});

describe('output', () => {
  it('is deterministic: scanning twice gives byte-identical BOMs', () => {
    const root = makeRepo(
      {
        'b.js': HASH + "crypto.createHmac('sha256', k);\n",
        'a/x.mjs': "import { webcrypto } from 'node:crypto';\nwebcrypto.subtle.digest('SHA-1', d);\n",
      },
      'myapp',
    );
    const one = serializeBom(scan(root).bom);
    const two = serializeBom(scan(root).bom);
    expect(one).toBe(two);
    const bom = JSON.parse(one);
    expect(bom.specVersion).toBe('1.7');
    expect(bom.metadata.component.name).toBe('myapp');
    expect(one).not.toMatch(/timestamp|serialNumber/);
    expect(bom.components.filter((c: { type: string }) => c.type === 'file').map((c: { name: string }) => c.name)).toEqual([
      'a/x.mjs',
      'b.js',
    ]);
  });
});
