import { describe, expect, it } from 'vitest';
import { found, makeRepo, scanSource } from './helpers.js';

describe('constant propagation', () => {
  it('resolves literals, const, never-reassigned let, concatenation and templates', () => {
    const src = [
      "const crypto = require('crypto');",
      "const A = 'sha256';",
      'function f() {',
      "  let b = 'sha1';",
      '  crypto.createHash(b);',
      '}',
      'crypto.createHash(A);',
      "crypto.createHash('sha' + (5 * 100 + 12));",
      'const BITS = 128;',
      "const MODE = 'gcm';",
      'crypto.createCipheriv(`aes-${BITS}-${MODE}`, k, iv);',
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual([
      'index.js:11 AES-128-GCM resolved',
      'index.js:5 SHA-1 resolved',
      'index.js:7 SHA-256 resolved',
      'index.js:8 SHA-512 resolved',
    ]);
  });

  it('resolves properties of const objects, as const, and static readonly fields', () => {
    const src = [
      "import { createHash, createHmac } from 'node:crypto';",
      "const CFG = { hash: 'sha384', nested: { mac: 'sha512' } } as const;",
      "class Algs { static readonly H = 'md5'; }",
      "const { hash } = CFG;",
      'createHash(CFG.hash);',
      "createHmac(CFG['nested'].mac, k);",
      'createHash(Algs.H);',
      'createHash(hash);',
      '',
    ].join('\n');
    expect(scanSource(src, 'index.ts')).toEqual([
      'index.ts:5 SHA-384 resolved',
      'index.ts:6 HMAC-SHA-512 resolved',
      'index.ts:7 MD5 resolved',
      'index.ts:8 SHA-384 resolved',
    ]);
  });

  it('resolves constants imported from other project files', () => {
    const root = makeRepo({
      'config.ts': "export const DIGEST = 'sha512';\nexport const CURVE = 'P-384';\n",
      'barrel.ts': "export { DIGEST as D } from './config';\n",
      'main.ts': [
        "import { createHash, generateKeyPairSync } from 'node:crypto';",
        "import { CURVE } from './config.js';",
        "import { D } from './barrel';",
        'createHash(D);',
        "generateKeyPairSync('ec', { namedCurve: CURVE });",
        '',
      ].join('\n'),
    });
    expect(found(root)).toEqual(['main.ts:4 SHA-512 resolved', 'main.ts:5 ECDSA-P-384 resolved']);
  });

  it('resolves shorthand properties through the variable they name', () => {
    const src = [
      "const jwt = require('jsonwebtoken');",
      "const algorithm = 'ES256';",
      'jwt.sign(p, k, { algorithm });',
      'function f(algorithm) { jwt.sign(p, k, { algorithm }); }',
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:3 ECDSA-P-256 resolved', 'index.js:4 UNRESOLVED unresolved']);
  });

  it('never guesses: parameters, reassignment, ternaries, env, ||, calls, mutated objects', () => {
    const src = [
      "const crypto = require('crypto');",
      'function p(alg) { return crypto.createHash(alg); }',
      "let r = 'md5'; r = 'sha1';",
      'crypto.createHash(r);',
      "crypto.createHash(x ? 'sha1' : 'sha256');",
      "crypto.createHash(process.env.H || 'sha256');",
      'crypto.createHash(pick());',
      "const M = { h: 'sha256' }; M.h = 'md5';",
      'crypto.createHash(M.h);',
      "for (const a of ['sha1']) crypto.createHash(a);",
      "const L = ['sha256']; L.push('md5');",
      'crypto.createHash(L[0]);',
      '',
    ].join('\n');
    const out = scanSource(src);
    expect(out).toHaveLength(8);
    expect(out.every((t) => t.endsWith('UNRESOLVED unresolved'))).toBe(true);
  });
});

describe('symbol origin resolution', () => {
  it('follows import styles, aliases and const aliases of crypto namespaces', () => {
    const src = [
      "import * as ns from 'node:crypto';",
      "import def from 'crypto';",
      "import { createHash as mk, webcrypto } from 'node:crypto';",
      "const { subtle } = require('crypto').webcrypto;",
      'const s2 = globalThis.crypto.subtle;',
      'const h = ns.createHash;',
      "ns.createHash('md5');",
      "def.createHmac('sha256', k);",
      "mk('sha1');",
      "subtle.digest('SHA-512', d);",
      "s2.digest({ name: 'SHA-256' }, d);",
      "webcrypto.subtle.digest('SHA-384', d);",
      "h('sha384');",
      "require('node:crypto').randomBytes(16);",
      'crypto.getRandomValues(buf);',
      '',
    ].join('\n');
    expect(scanSource(src, 'index.mjs')).toEqual([
      'index.mjs:10 SHA-512 resolved',
      'index.mjs:11 SHA-256 resolved',
      'index.mjs:12 SHA-384 resolved',
      'index.mjs:13 SHA-384 resolved',
      'index.mjs:14 CSPRNG resolved',
      'index.mjs:15 CSPRNG resolved',
      'index.mjs:7 MD5 resolved',
      'index.mjs:8 HMAC-SHA-256 resolved',
      'index.mjs:9 SHA-1 resolved',
    ]);
  });

  it('recognises libraries by module specifier only', () => {
    const root = makeRepo({
      'fake.js': 'module.exports = { sign: () => 1, sha256: () => 2 };\n',
      'index.js': [
        "const jwt = require('jsonwebtoken');",
        "const fake = require('./fake');",
        "const { sha256 } = require('@noble/hashes/sha2');",
        "const other = require('jsonwebtoken-lite');",
        'jwt.sign(p, k);',
        "fake.sign(p, k, { algorithm: 'HS256' });",
        'sha256(x);',
        "other.sign(p, k, { algorithm: 'RS256' });",
        '',
      ].join('\n'),
    });
    expect(found(root)).toEqual(['index.js:5 HMAC-SHA-256 resolved', 'index.js:7 SHA-256 resolved']);
  });

  it('follows re-exports of node:crypto through a local barrel file', () => {
    const root = makeRepo({
      'cryptoUtil.ts': "export { createHash } from 'node:crypto';\n",
      'main.ts': "import { createHash } from './cryptoUtil';\ncreateHash('sha256');\n",
    });
    expect(found(root)).toEqual(['main.ts:2 SHA-256 resolved']);
  });
});

describe('shadowing and false-positive traps', () => {
  it('ignores same-named locals, shadowing parameters and local modules', () => {
    const root = makeRepo({
      'crypto.js': 'module.exports = { createHash: (n) => n };\n',
      'index.js': [
        "const crypto = require('crypto');",
        'function a(crypto) { return crypto.createHash("md5"); }',
        'function b() { const crypto = { subtle: { digest() {} } }; return crypto.subtle.digest("SHA-1", d); }',
        'function c() { function createHash() {} return createHash("md5"); }',
        "const local = require('./crypto');",
        "local.createHash('sha1');",
        "crypto.createHash('sha256');",
        '',
      ].join('\n'),
    });
    expect(found(root)).toEqual(['index.js:7 SHA-256 resolved']);
  });

  it('does not count calls inside comments, strings or templates', () => {
    const src = [
      "const crypto = require('crypto');",
      "// crypto.createHash('md5')",
      "/* crypto.createCipheriv('rc4', k, null) */",
      'const s = "crypto.createHash(\'sha1\')";',
      "const t = `crypto.createHash('sha1') ${1}`;",
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual([]);
  });

  it('a local function named require does not create a module binding', () => {
    const src = "function require(x) { return { createHash() {} }; }\nrequire('crypto').createHash('md5');\n";
    expect(scanSource(src)).toEqual([]);
  });

  it('type-only imports are not values', () => {
    const src = "import type { Hash } from 'node:crypto';\nexport const f = (h: Hash) => h.update('x');\n";
    expect(scanSource(src, 'index.ts')).toEqual([]);
  });
});

describe('names that exist on Object.prototype', () => {
  it.each(['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'])('%s is never found in a lookup table', (name) => {
    const src = [
      "import crypto from 'node:crypto';",
      `import * as h from '@noble/hashes/sha2';`,
      `import * as c from '@noble/curves/ed25519';`,
      `crypto.createHash('${name}');`,
      `crypto.createDiffieHellmanGroup('${name}');`,
      `crypto.subtle.encrypt({ name: '${name}' }, k, d);`,
      `h.${name}(d);`,
      `c.${name}.sign(d, k);`,
      '',
    ].join('\n');
    // A constant but unknown algorithm name is reported under that very name
    // (the policy then says "not covered"), never as a member of Object.
    const resolved = scanSource(src).filter((l) => l.endsWith(' resolved'));
    expect(resolved).toEqual([`index.js:4 ${name} resolved`, `index.js:6 ${name.toUpperCase()} resolved`]);
  });
});
