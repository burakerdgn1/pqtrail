// Regression tests for the extra review round of the scanner (findings G1-G11).
import { describe, expect, it } from 'vitest';
import { found, makeRepo, scanSource } from './helpers.js';

const J = "const jwt = require('jsonwebtoken');";
const C = "const crypto = require('crypto');";
const O = 'const o = {};';
const S = 'jwt.sign(p, k, o); // <-';
const U = ['UNRESOLVED unresolved'];
const HS = ['HMAC-SHA-256 resolved'];

function at(lines: string[]): string[] {
  const marked = lines.flatMap((l, i) => (l.includes('// <-') ? [i + 1] : []));
  return scanSource(`${lines.join('\n')}\n`)
    .filter((t) => marked.some((n) => t.startsWith(`index.js:${n} `)))
    .map((t) => t.replace(/^\S+ /, ''));
}

describe('G1-G5, G10: objects that may have changed', () => {
  it.each<[string, string[]]>([
    ['G1 escape after the call, object outlives it', [J, O, 'function s(k, p) {', S, 'p(o); }']],
    ['G2 overridden method', [J, O, 'class A { customize(x) {} run() { this.customize(o);', S, '} }', "class B extends A { customize(x) { x.algorithm = 'RS256'; } }"]],
    ['G3 forEach', [J, O, '[o].forEach((x) => { x.algorithm = a; });', S]],
    ['G3 Map', [J, O, "new Map([['a', o]]).get('a').algorithm = a;", S]],
    ['G3 Set', [J, O, 'const s = new Set([o]); for (const x of s.values()) x.algorithm = a;', S]],
    ['G3 array spread', [J, O, '[...[o]][0].algorithm = a;', S]],
    ['G3 spread into a call', [J, O, 'enrich(...[o]);', S]],
    ['G4 returned', [J, O, 'function getOpts() { return o; }', 'getOpts().algorithm = a;', S]],
    ['G4 returned by an arrow', [J, O, 'const getOpts = () => o;', 'getOpts().algorithm = a;', S]],
    ['G4 returned by a method', [J, O, 'const api = { get() { return o; } };', 'api.get().algorithm = a;', S]],
    ['G4 thrown', [J, O, 'try { throw o; } catch (e) { e.algorithm = a; }', S]],
    ['G4 arguments', [J, O, 'function f() { arguments[0].algorithm = a; }', 'f(o);', S]],
    ['G4 tagged template', [J, O, 'tag`${o}`;', S]],
    ['G5 Object.assign source', [J, O, 'class A { constructor() { Object.assign(this, { o }); } set() { this.o.algorithm = a; } }', S]],
    ['G10 unknown debug', [J, O, 'plugins.debug(o);', S]],
  ])('%s', (_n, lines) => {
    expect(at(lines)).toEqual(U);
  });

  it.each<[string, string[]]>([
    ['escape after the call, fresh object', [J, 'function s(k, p) {', O, S, 'p(o); }']],
    ['returned and only read', [J, O, 'function getOpts() { return o; }', 'console.log(getOpts().algorithm);', S]],
    ['tested and printed', [J, O, 'if (o && typeof o === "object") log(`${o}`);', S]],
    ['a logger from a package', [J, "const out = require('pino')();", O, 'out.info(o);', S]],
  ])('%s', (_n, lines) => {
    expect(at(lines)).toEqual(HS);
  });
});

describe('G6-G8: writes from other files', () => {
  it('G6 unresolved path alias', () => {
    const root = makeRepo({
      'cfg.ts': 'export const o = {};\n',
      'b.ts': "import { o } from '@/cfg';\no.algorithm = a;\n",
      'main.ts': "import jwt from 'jsonwebtoken';\nimport { o } from './cfg';\njwt.sign(p, k, o);\n",
    });
    expect(found(root)).toEqual(['main.ts:3 UNRESOLVED unresolved']);
  });

  it('G7 subclass in another file', () => {
    const root = makeRepo({
      'a.js': `${J}\nclass A { opts = {}; sign() { jwt.sign(p, k, this.opts); } }\nmodule.exports = { A };\n`,
      'b.js': "const { A } = require('./a');\nclass B extends A { f() { this.opts.algorithm = a; } }\n",
    });
    expect(found(root)).toEqual(['a.js:2 UNRESOLVED unresolved']);
  });

  it('G8 named CommonJS export written by an importer', () => {
    const root = makeRepo({
      'cfg.js': "exports.algorithm = 'sha256';\n",
      'main.js': `${C}\nconst cfg = require('./cfg');\ncfg.algorithm = process.env.H;\ncrypto.createHash(cfg.algorithm);\n`,
    });
    expect(found(root)).toEqual(['main.js:4 UNRESOLVED unresolved']);
  });
});

describe('G9, G11: callees that are not one constant API', () => {
  const N = ["const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa');", "const { ed25519 } = require('@noble/curves/ed25519');"];
  it.each<[string, string[]]>([
    ['G9 conditional function', [...N, '(pq ? ml_dsa65.sign : ed25519.sign)(m, k); // <-']],
    ['G9 conditional object', [...N, '(pq ? ml_dsa65 : ed25519).sign(m, k); // <-']],
    ['G9 table', [...N, 'const T = { a: ml_dsa65.sign, b: ed25519.sign };', 'T[a](m, k); // <-']],
    ['G9 conditional key', [C, "crypto[f ? 'createHash' : 'createHmac']('sha1'); // <-"]],
    ['G9 conditional method', [C, "(f ? crypto.createHash : crypto.createHmac)('sha1'); // <-"]],
    ['G11 Reflect.apply', [C, "Reflect.apply(crypto.createHash, crypto, ['sha512']); // <-"]],
    ['G11 callback', [C, "['md5'].forEach(crypto.createHash); // <-"]],
  ])('%s', (_n, lines) => {
    expect(at(lines)).toEqual(U);
  });
});
