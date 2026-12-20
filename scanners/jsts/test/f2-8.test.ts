// Edge cases of CONVENTIONS section 11 that the corpus does not cover.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { tuples } from '../src/measure.js';
import { scan } from '../src/scan.js';

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
});

/** Scans the files and returns "line name" (with " ?" for unresolved), sorted. */
function found(files: Record<string, string> | string): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqtrail-f28-'));
  dirs.push(dir);
  for (const [name, text] of Object.entries(typeof files === 'string' ? { 'index.js': files } : files)) {
    fs.writeFileSync(path.join(dir, name), text);
  }
  return tuples(scan(dir).bom)
    .map((t) => t.split('|'))
    .map(([, line, name, , resolution]) => `${line} ${name}${resolution === 'unresolved' ? ' ?' : ''}`)
    .sort();
}

describe('TLS options', () => {
  const tls = "const tls = require('tls');\n";

  it('does not guess a value that one of several objects may set', () => {
    expect(found(`${tls}tls.createServer(process.env.DEV ? { minVersion: 'TLSv1' } : { minVersion: 'TLSv1.2' });`)).toEqual(['2 tls ?']);
    expect(found(`${tls}function f(x) { tls.createServer({ ...(x && { minVersion: 'TLSv1' }) }); }`)).toEqual(['2 tls ?']);
    expect(found(`${tls}function f(x) { tls.createServer(x || { ciphers: 'RC4-SHA' }); }`)).toEqual(['2 tls ?']);
  });

  it('follows Object.assign with an unknown part: the order decides', () => {
    expect(found(`${tls}function f(u) { tls.createServer(Object.assign({}, u, { minVersion: 'TLSv1.2' })); }`)).toEqual(['2 tls 1.2']);
    expect(found(`${tls}function f(u) { tls.createServer(Object.assign({ minVersion: 'TLSv1.2' }, u)); }`)).toEqual(['2 tls ?']);
  });

  it('is unresolved when a written option is changed or the object is handed out', () => {
    expect(found(`${tls}const o = { minVersion: 'TLSv1.2' };\no.minVersion = process.env.V;\ntls.createServer(o);`)).toEqual(['4 tls ?']);
    expect(found(`${tls}const o = { minVersion: 'TLSv1.2' };\nrequire('x').tune(o);\ntls.createServer(o);`)).toEqual(['4 tls ?']);
  });

  it('says nothing about options it cannot see', () => {
    expect(found(`${tls}module.exports = (o) => tls.connect(o);\ntls.connect(443, 'h', () => {});\nfunction g(a) { tls.createServer({ ...a }); }`)).toEqual([]);
    expect(found(`${tls}tls.createServer({ minVersion: undefined, ciphers: 'HIGH:!aNULL' });`)).toEqual([]);
  });

  it('reads long cipher lists and drops suites that are removed again', () => {
    const many = Array.from({ length: 12 }, () => "'ECDHE-RSA-AES128-GCM-SHA256'").join(', ');
    expect(found(`${tls}tls.createSecureContext({ ciphers: [${many}, '!RC4-SHA', 'RC4-SHA'].join(':') });`)).toEqual([
      '2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
      '2 tls',
    ]);
  });

  it('subtracts only flags that are certainly set', () => {
    const src = `${tls}const { constants } = require('crypto');\nfunction f(x) { tls.createServer({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', secureOptions: x ? constants.SSL_OP_NO_TLSv1_2 : 0 }); }`;
    expect(found(src)).toEqual(['3 tls 1.2', '3 tls 1.3']);
    const viaBinding = `${tls}const { constants } = require('crypto');\nconst off = process.env.X ? constants.SSL_OP_NO_TLSv1_2 : 0;\ntls.createServer({ minVersion: 'TLSv1.2', secureOptions: off });`;
    expect(found(viaBinding)).toEqual(['4 tls 1.2']);
  });

  it('ends on cyclic spreads', () => {
    expect(found(`${tls}const a = { ...b, minVersion: 'TLSv1.3' };\nconst b = { ...a };\ntls.createServer(b);`).length).toBeLessThanOrEqual(1);
  });
});

describe('libraries from project functions', () => {
  const md5 = 'get().md.md5.create();';
  const forge = "const forge = require('node-forge');\n";

  it('needs the same library on every path', () => {
    expect(found(`${forge}function get(x) { if (x) return forge; return forge; }\n${md5}`)).toEqual(['3 MD5']);
    for (const body of [
      'function get(x) { if (x) return forge; }',
      'function get(x) { if (x) return; return forge; }',
      'function get(x) { return x || forge; }',
      'function get(x) { return x ? forge : { md: 1 }; }',
      'function get(x) { const lib = x || forge; return lib; }',
      'function get(lib = forge) { return lib; }',
      'let c; exports.set = (v) => { c = v; };\nfunction get() { if (!c) c = forge; return c; }',
      'async function get() { return forge; }',
      'function* get() { return forge; }',
    ]) {
      expect(found(`${forge}${body}\n${md5}`), body).toEqual([]);
    }
  });

  it('ignores a property that the caller replaces', () => {
    expect(found(`${forge}function get() { return { lib: forge }; }\nconst t = get();\nt.lib = require('./fake');\nt.lib.md.md5.create();`)).toEqual([]);
  });

  it('does not take constants from a return value', () => {
    const src = "const crypto = require('crypto');\nfunction cfg() { return { alg: 'md5' }; }\nfunction name() { return 'md5'; }\ncrypto.createHash(cfg().alg);\ncrypto.createHash(name());";
    expect(found(src)).toEqual(['4 UNRESOLVED ?', '5 UNRESOLVED ?']);
  });

  it('ends on recursive functions and cyclic imports', () => {
    expect(found(`function get() { return get(); }\n${md5}`)).toEqual([]);
    expect(found(`function a(x) { return x ? b(x) : a(x); }\nfunction b(x) { return x ? a(x) : b(x); }\na(1).md.md5.create();`)).toEqual([]);
    expect(
      found({
        'a.js': "const b = require('./b');\nexports.get = () => b.get();",
        'b.js': "const a = require('./a');\nexports.get = () => a.get();",
        'index.js': "require('./a').get().md.md5.create();",
      }),
    ).toEqual([]);
  });
});

describe('key lengths', () => {
  const forge = "const forge = require('node-forge');\nconst crypto = require('crypto');\n";
  const use = (key: string): string[] => found(`${forge}${key}\nforge.cipher.createCipher('AES-CBC', k);`).filter((t) => t.includes('AES'));

  it('reads slices, encodings and derivation lengths', () => {
    expect(use('const k = crypto.randomBytes(64).subarray(0, 32);')).toEqual(['4 AES-256-CBC']);
    expect(use("const k = Buffer.from('AAECAwQFBgcICQoLDA0ODw==', 'base64');")).toEqual(['4 AES-128-CBC']);
    expect(use("const k = forge.util.hexToBytes('000102030405060708090a0b0c0d0e0f');")).toEqual(['4 AES-128-CBC']);
    expect(use("const k = crypto.scryptSync('p', 's', 24);")).toEqual(['4 AES-192-CBC']);
  });

  it('keeps the family name when the length is not certain', () => {
    for (const key of [
      "const k = Buffer.from('zz0102030405060708090a0b0c0d0e0f', 'hex');",
      'const k = crypto.randomBytes(64).subarray(process.env.N);',
      "const k = new Uint8Array(32).toString('binary');",
      'const k = crypto.randomBytes(32, () => {});',
      'let k = crypto.randomBytes(32);\nk = other();',
      'const o = { k: crypto.randomBytes(32) };\no.k = other();\nconst k = o.k;',
      'class Buffer2 {}\nconst Buffer = require("./b");\nconst k = Buffer.alloc(32);',
    ]) {
      expect(found(`${forge}${key}\nforge.cipher.createCipher('AES-CBC', k);`).filter((t) => t.includes('AES')), key).toEqual([expect.stringContaining('AES-CBC')]);
    }
  });

  it('does not trust a WordArray that is changed in place', () => {
    const js = "const C = require('crypto-js');\nconst k = C.lib.WordArray.random(16);\n";
    expect(found(`${js}C.AES.encrypt('m', k, {});`)).toContain('3 AES-128-CBC');
    expect(found(`${js}k.concat(C.lib.WordArray.random(16));\nC.AES.encrypt('m', k, {});`)).toContain('4 AES-CBC');
    expect(found(`${js}k.sigBytes = 32;\nC.AES.encrypt('m', k, {});`)).toContain('4 AES-CBC');
  });

  it('takes a passphrase as 256 bits only without a custom kdf', () => {
    const js = "const C = require('crypto-js');\n";
    expect(found(`${js}C.AES.encrypt('m', \`pass-\${process.env.X}\`);`)).toEqual(['2 AES-256-CBC']);
    expect(found(`${js}C.AES.encrypt('m', 'pw', { kdf: require('./kdf') });`)).toEqual(['2 AES-CBC']);
    expect(found(`${js}C.AES.encrypt('m', process.env.KEY);`)).toEqual(['2 AES-CBC']);
  });
});

describe('TLS options written later or built by a function (F2-9)', () => {
  const tls = "const tls = require('tls');\n";

  it('applies certain writes before the call and ignores later ones', () => {
    expect(found(`${tls}const o = {};\no.minVersion = 'TLSv1.3';\ntls.createServer(o);\no.minVersion = 'TLSv1';`)).toEqual(['4 tls 1.3']);
  });

  it('does not carry a write on one built object to another', () => {
    const src = `${tls}const build = () => ({ minVersion: 'TLSv1.2' });\nconst a = build();\na.minVersion = 'TLSv1';\ntls.createServer(build());`;
    expect(found(src)).toEqual(['5 tls 1.2']);
  });

  it('is unresolved when an alias writes the option', () => {
    expect(found(`${tls}const o = { minVersion: 'TLSv1.2' };\nconst p = o;\np.minVersion = 'TLSv1';\ntls.createServer(o);`)).toEqual(['5 tls ?']);
  });

  it('ends on recursive builders', () => {
    expect(found(`${tls}function b(n) { return n ? b(n - 1) : { minVersion: 'TLSv1.2' }; }\ntls.createServer(b(1));`)).toEqual(['3 tls ?']);
  });
});
