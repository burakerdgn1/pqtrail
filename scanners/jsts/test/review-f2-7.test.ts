// Regression tests for the independent review of the scanner (findings C1, C2, C4-C7).
import { describe, expect, it } from 'vitest';
import { scan } from '../src/scan.js';
import { found, makeRepo, scanSource } from './helpers.js';

const J = "const jwt = require('jsonwebtoken');";
const C = "const crypto = require('crypto');";

/** Names reported on the lines marked `// <-`. */
function at(lines: string[], file = 'index.js'): string[] {
  const marked = lines.flatMap((l, i) => (l.includes('// <-') ? [i + 1] : []));
  return scanSource(`${lines.join('\n')}\n`, file)
    .filter((t) => marked.some((n) => t.startsWith(`${file}:${n} `)))
    .map((t) => t.replace(/^\S+ /, ''));
}
const U = ['UNRESOLVED unresolved'];

describe('C1/C4: spread arguments', () => {
  it.each([
    [[J, 'jwt.sign(...args); // <-'], U],
    [[J, 'jwt.sign(p, ...rest); // <-'], U],
    [[J, 'jwt.sign(p, k, ...rest); // <-'], U],
    [[J, "const A = [p, k, { algorithm: 'RS256' }];", 'jwt.sign(...A); // <-'], ['RSASSA-PKCS1-SHA-256 resolved']],
    [[J, 'const A = [p, k];', 'jwt.sign(...A); // <-'], ['HMAC-SHA-256 resolved']],
    [[J, 'const A = [p];', 'A.push(k, o);', 'jwt.sign(...A); // <-'], U],
    [[C, "crypto.pbkdf2Sync(...base, 1000, 32, 'sha1', 'sha512'); // <-"], U],
    [[C, "const B = [pw, salt];", "crypto.pbkdf2Sync(...B, 1000, 64, 'sha512'); // <-"], ['PBKDF2-HMAC-SHA-512 resolved']],
    [[C, "crypto.createHash('sha256', ...rest); // <-"], ['SHA-256 resolved']],
    [[C, 'crypto.createHash(...a); // <-'], U],
    [[C, "crypto.generateKeyPairSync('rsa', ...a); // <-"], ['RSA resolved']],
    [[C, 'const { privateKey } = crypto.generateKeyPairSync(...a, "ed25519");', 'crypto.sign(null, d, privateKey); // <-'], U],
    [[C, 'const { privateKey } = crypto.generateKeyPairSync("ed25519");', 'crypto.sign(...a, null, d, privateKey); // <-'], U],
    [['crypto.subtle.importKey(...a, "raw", d, "AES-GCM"); // <-'], U],
  ])('%j', (lines, want) => {
    expect(at(lines)).toEqual(want);
  });
});

describe('C2: objects that are aliased or escape', () => {
  const O = "const opts = { algorithm: 'RS256' };";
  const RS = ['RSASSA-PKCS1-SHA-256 resolved'];
  const pair = "const pair = crypto.generateKeyPairSync('ed25519');";
  it.each<[string, string[], string[]]>([
    ['pair mutated through an alias', [C, pair, 'const p2 = pair;', 'p2.privateKey = rsa;', 'crypto.sign(null, d, pair.privateKey); // <-'], U],
    ['pair mutated through a late alias', [C, pair, 'let p2;', 'p2 = pair;', 'p2.privateKey = rsa;', 'crypto.sign(null, d, pair.privateKey); // <-'], U],
    ['pair passed to an unknown function', [C, pair, 'swap(pair);', 'crypto.sign(null, d, pair.privateKey); // <-'], U],
    ['absent option and an unknown function', [J, 'const opts = { expiresIn: 60 };', 'enrich(opts);', 'jwt.sign(p, k, opts); // <-'], U],
    ['alias', [J, O, 'const o2 = opts;', "o2.algorithm = 'HS256';", 'jwt.sign(p, k, opts); // <-'], U],
    ['alias of an alias', [J, O, 'const a = opts, b = a;', "b.algorithm = 'HS256';", 'jwt.sign(p, k, opts); // <-'], U],
    ['stored in another object', [J, O, 'const all = { jwt: opts };', "all.jwt.algorithm = 'HS256';", 'jwt.sign(p, k, opts); // <-'], U],
    ['container passed on', [J, O, 'setup({ jwt: opts });', 'jwt.sign(p, k, opts); // <-'], U],
    ['local function that mutates', [J, O, "function enrich(o) { o.algorithm = 'HS256'; }", 'enrich(opts);', 'jwt.sign(p, k, opts); // <-'], U],
    ['Object.assign', [J, O, 'Object.assign(opts, extra);', 'jwt.sign(p, k, opts); // <-'], U],
    ['call inside another function', [J, O, 'enrich(opts);', 'function f() { return jwt.sign(p, k, opts); } // <-'], U],
    ['call later in the same loop', [J, O, 'for (;;) {', 'jwt.sign(p, k, opts); // <-', 'enrich(opts); }'], U],
    ['destructured nested object', [J, "const cfg = { jwt: { algorithm: 'RS256' } };", 'const { jwt: j } = cfg;', "j.algorithm = 'HS256';", 'jwt.sign(p, k, cfg.jwt); // <-'], U],

    ['read-only use', [J, O, 'console.log(opts, opts.algorithm);', 'JSON.stringify(opts); Object.freeze(opts); Object.keys(opts);', 'jwt.sign(p, k, opts); // <-'], RS],
    ['logger', [J, O, "logger.info('options', opts);", 'jwt.sign(p, k, opts); // <-'], RS],
    ['two library calls', [J, O, 'jwt.sign(p, k1, opts);', 'jwt.sign(p, k, opts); // <-'], RS],
    ['copy', [J, O, "const o2 = { ...opts }; o2.algorithm = 'HS256'; enrich(o2);", 'jwt.sign(p, k, opts); // <-'], RS],
    ['local function that only reads', [J, O, 'const show = (o) => `${o.algorithm}`;', 'show(opts);', 'jwt.sign(p, k, opts); // <-'], RS],
    ['escape after the call', [J, 'function f() {', O, 'const t = jwt.sign(p, k, opts); // <-', 'audit(opts); return t; }'], RS],
    ['another property is set', [J, O, 'opts.expiresIn = 60;', 'jwt.sign(p, k, opts); // <-'], RS],
    ['a primitive member is passed', [J, O, 'enrich(opts.algorithm);', 'jwt.sign(p, k, opts); // <-'], RS],
  ])('%s', (_n, lines, want) => {
    expect(at(lines)).toEqual(want);
  });

  it('sees mutation from another file', () => {
    const root = makeRepo({
      'config.js': "const JWT = { algorithm: 'RS256' };\nmodule.exports = { JWT };\n",
      'patch.js': "const { JWT } = require('./config');\nJWT.algorithm = process.env.ALG;\n",
      'main.js': `${J}\nconst { JWT } = require('./config');\njwt.sign(p, k, JWT);\n`,
    });
    expect(found(root)).toEqual(['main.js:3 UNRESOLVED unresolved']);
  });
});

describe('C5: jose generateKeyPair curve option', () => {
  const I = "const { generateKeyPair } = require('jose');";
  it.each([
    ["'EdDSA', { crv: 'Ed448' }", 'Ed448 resolved'],
    ["'EdDSA', { crv: 'Ed25519' }", 'Ed25519 resolved'],
    ["'EdDSA'", 'Ed25519 resolved'],
    ["'EdDSA', { extractable: true }", 'Ed25519 resolved'],
    ["'EdDSA', { crv }", 'UNRESOLVED unresolved'],
    ["'EdDSA', opts", 'UNRESOLVED unresolved'],
    ["'ECDH-ES', { crv: 'X25519' }", 'X25519 resolved'],
    ["'ECDH-ES', { crv: 'P-384' }", 'ECDH-P-384 resolved'],
  ])('%s -> %s', (args, want) => {
    expect(at([I, `generateKeyPair(${args}); // <-`])).toEqual([want]);
  });
});

describe('C6: a deeply nested file', () => {
  const good = `${C}\ncrypto.createHash('md5');\n`;
  it.each<[string, string]>([
    ['parentheses', `${'('.repeat(4000)}1${')'.repeat(4000)};\n`],
    ['arrays', `x = ${'['.repeat(4000)}${']'.repeat(4000)};\n`],
    ['blocks', `${'{'.repeat(4000)}${'}'.repeat(4000)}\n`],
    ['unary', `x = ${'!'.repeat(8000)}1;\n`],
    ['sums', `x = ${'a+'.repeat(4000)}a;\n`],
    ['member chain', `x = a${'.b'.repeat(4000)};\n`],
    ['call chain', `a${'.b()'.repeat(2000)};\n`],
    ['functions', `${'()=>'.repeat(2000)}1;\n`],
    ['moderate nesting', `${C}\nx = ${'['.repeat(900)}crypto.createHash('sha1')${']'.repeat(900)};\n`],
  ])('%s: the other files are still reported', (_n, text) => {
    const root = makeRepo({ 'a.js': good, 'deep.js': text, 'z.js': good });
    const r = scan(root);
    const hits = r.findings.map((f) => `${f.location} ${f.asset.name}`);
    expect(hits).toContain('a.js MD5');
    expect(hits).toContain('z.js MD5');
    const props = r.bom.metadata.properties!;
    const skipped = props.filter((p) => p.name === 'pqtrail:skipped.path').map((p) => p.value);
    // Either analysed completely or listed as skipped with the reason: never silent.
    if (skipped.length > 0) {
      expect(skipped).toEqual(['deep.js']);
      expect(props).toContainEqual({ name: 'pqtrail:skipped.tooComplex', value: '1' });
      expect(props).toContainEqual({ name: 'pqtrail:filesScanned', value: '2' });
    } else if (text.includes('sha1')) expect(hits).toContain('deep.js SHA-1');
  });

  it('names the file and the reason', () => {
    const r = scan(makeRepo({ 'a.js': good, 'src/deep.js': `${'('.repeat(8000)}1${')'.repeat(8000)};\n` }));
    expect(r.skipped.tooComplex).toBe(1);
    expect(r.skippedPaths).toEqual(['src/deep.js']);
  });
});

describe('C7: cost of property lookup', () => {
  const big = (n: number): string => Array.from({ length: n }, (_, i) => `k${i}: 'sha256'`).join(', ');

  it('many reads of one large object are linear', () => {
    const n = 8000;
    const reads = Array.from({ length: n }, (_, i) => `crypto.createHash(T.k${i});`).join('\n');
    const t0 = Date.now();
    const out = scanSource(`${C}\nconst T = { ${big(n)} };\n${reads}\n`);
    expect(Date.now() - t0).toBeLessThan(4000);
    expect(out).toHaveLength(n);
    expect(out.every((t) => t.endsWith('SHA-256 resolved'))).toBe(true);
  });

  it('many spreads and computed keys stay bounded', () => {
    const spreads = Array.from({ length: 3000 }, (_, i) => `...T, [x${i}]: 1`).join(', ');
    const reads = Array.from({ length: 1000 }, (_, i) => `crypto.createHash(S.a${i});`).join('\n');
    const t0 = Date.now();
    const out = scanSource(`${C}\nconst T = { a: 1 };\nconst S = { ${spreads} };\n${reads}\n`);
    expect(Date.now() - t0).toBeLessThan(4000);
    expect(out.every((t) => t.endsWith('UNRESOLVED unresolved'))).toBe(true);
  });

  it('a chain of spreads is not exponential', () => {
    const chain = Array.from({ length: 30 }, (_, i) => `const o${i + 1} = { ...o${i}, ...o${i} };`).join('\n');
    const t0 = Date.now();
    scanSource(`${C}\nconst o0 = {};\n${chain}\ncrypto.createHash(o30.alg);\n`);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it('many calls that share one JWK are linear', () => {
    const n = 2000;
    const calls = Array.from({ length: n }, () => "crypto.sign(null, d, crypto.createPrivateKey({ key: JWK, format: 'jwk' }));").join('\n');
    const t0 = Date.now();
    const out = scanSource(`${C}\nconst JWK = { kty: 'OKP', crv: 'Ed25519', ${big(n)} };\n${calls}\n`);
    expect(Date.now() - t0).toBeLessThan(4000);
    expect(out).toHaveLength(n);
  });

  it('many same-named objects that escape are linear', () => {
    const n = 2000;
    const fns = Array.from({ length: n }, (_, i) => `function f${i}() { const opts = { h: 'sha256' }; use(opts); crypto.createHash(opts.h); }`).join('\n');
    const t0 = Date.now();
    const out = scanSource(`${C}\n${fns}\n`);
    expect(Date.now() - t0).toBeLessThan(4000);
    expect(out).toHaveLength(n);
  });
});
