import { describe, expect, it } from 'vitest';
import { scanSource } from './helpers.js';

const IMPORT =
  "const { sign, verify, generateKeyPair, generateKeyPairSync, createPrivateKey, createPublicKey, constants } = require('node:crypto');";

/** Names reported on the line marked `// <-` (every other line is ignored). */
function at(lines: string[]): string[] {
  const src = [IMPORT, ...lines, ''].join('\n');
  const marked = src.split('\n').flatMap((l, i) => (l.includes('// <-') ? [i + 1] : []));
  return scanSource(src)
    .filter((t) => marked.some((n) => t.startsWith(`index.js:${n} `)))
    .map((t) => t.replace(/^index\.js:\d+ /, ''));
}

const U = ['UNRESOLVED unresolved'];

describe('sign(null, ...) with a traceable key', () => {
  it.each([
    ["'ed25519'", 'Ed25519'],
    ["'ed448'", 'Ed448'],
    ["'ec', { namedCurve: 'prime256v1' }", 'ECDSA-P-256'],
    ["'ec', { namedCurve: process.env.CURVE }", 'ECDSA'],
    ["'rsa', { modulusLength: 2048 }", 'RSASSA-PKCS1'],
    ["'rsa-pss', { modulusLength: 2048 }", 'RSA-PSS'],
    ["'dsa', { modulusLength: 2048 }", 'DSA-2048'],
    ["'ml-dsa-65'", 'ML-DSA-65'],
  ])('generateKeyPairSync(%s) -> %s', (args, name) => {
    const lines = [`const { privateKey, publicKey } = generateKeyPairSync(${args});`];
    expect(at([...lines, 'sign(null, d, privateKey); // <-'])).toEqual([`${name} resolved`]);
    expect(at([...lines, 'verify(null, d, publicKey, s); // <-'])).toEqual([`${name} resolved`]);
  });

  it('follows aliases, pair objects, direct members and renamed bindings', () => {
    expect(at(["const kp = generateKeyPairSync('ed25519');", 'sign(null, d, kp.privateKey); // <-'])).toEqual(['Ed25519 resolved']);
    expect(at(["const kp = generateKeyPairSync('ed25519');", 'const { privateKey: k } = kp;', 'const a = k;', 'sign(null, d, a); // <-'])).toEqual([
      'Ed25519 resolved',
    ]);
    expect(at(["sign(null, d, generateKeyPairSync('ed25519')['privateKey']); // <-"])).toEqual(['Ed25519 resolved', 'Ed25519 resolved']);
    expect(at(["let { privateKey } = generateKeyPairSync('ed25519');", 'sign(undefined, d, privateKey); // <-'])).toEqual(['Ed25519 resolved']);
  });

  it('follows the generateKeyPair callback parameters', () => {
    expect(at(["generateKeyPair('ed25519', (err, pub, priv) => {", '  sign(null, d, priv); // <-', '});'])).toEqual(['Ed25519 resolved']);
    expect(
      at(["generateKeyPair('ec', { namedCurve: 'P-384' }, function (err, pub, priv) {", '  verify(null, d, pub, s); // <-', '});']),
    ).toEqual(['ECDSA-P-384 resolved']);
    expect(at(["generateKeyPair('ed25519', (err) => {", '  sign(null, d, err); // <-', '});'])).toEqual(U);
  });

  it('follows createPrivateKey / createPublicKey over a traceable key or a constant JWK', () => {
    const kp = "const kp = generateKeyPairSync('ed25519');";
    expect(at([kp, 'const pub = createPublicKey(kp.privateKey);', 'verify(null, d, pub, s); // <-'])).toEqual(['Ed25519 resolved']);
    expect(at([kp, "const k = createPrivateKey({ key: kp.privateKey, format: 'pem' });", 'sign(null, d, k); // <-'])).toEqual([
      'Ed25519 resolved',
    ]);
    const jwk = (j: string): string[] => [`const k = createPrivateKey({ key: ${j}, format: 'jwk' });`, 'sign(null, d, k); // <-'];
    expect(at(jwk("{ kty: 'OKP', crv: 'Ed25519', x, d }"))).toEqual(['Ed25519 resolved']);
    expect(at(jwk("{ kty: 'EC', crv: 'P-256', x, y, d }"))).toEqual(['ECDSA-P-256 resolved']);
    expect(at(jwk("{ kty: 'RSA', n, e }"))).toEqual(['RSASSA-PKCS1 resolved']);
    expect(at(jwk("{ kty: 'OKP', crv, x, d }"))).toEqual(U);
    expect(at(jwk("{ kty: 'OKP', crv: 'Ed25519', ...rest }"))).toEqual(U);
  });

  it('accepts an inline { key } object, but only without a padding override for RSA', () => {
    const rsa = "const { privateKey: key } = generateKeyPairSync('rsa', { modulusLength: 2048 });";
    expect(at([rsa, 'sign(null, d, { key }); // <-'])).toEqual(['RSASSA-PKCS1 resolved']);
    expect(at([rsa, 'sign(null, d, { key: key, padding: constants.RSA_PKCS1_PSS_PADDING }); // <-'])).toEqual(U);
    expect(at([rsa, 'sign(null, d, { key, ...opts }); // <-'])).toEqual(U);
    expect(at(["const { privateKey: key } = generateKeyPairSync('ed25519');", 'sign(null, d, { ...opts, key }); // <-'])).toEqual(U);
  });

  it('works inside one function, also from a nested block', () => {
    const body = ["  const { privateKey } = generateKeyPairSync('ed25519');", '  if (d) {', '    return sign(null, d, privateKey); // <-', '  }'];
    expect(at(['function f(d) {', ...body, '}'])).toEqual(['Ed25519 resolved']);
  });
});

describe('sign(null, ...) stays unresolved', () => {
  const gen = "generateKeyPairSync('ed25519')";
  it.each<[string, string[]]>([
    ['parameter', ['function f(k) { return sign(null, d, k); } // <-']],
    ['PEM input', ['const k = createPrivateKey(process.env.KEY);', 'sign(null, d, k); // <-']],
    ['key from another scope', [`const { privateKey } = ${gen};`, 'function f() { return sign(null, d, privateKey); } // <-']],
    ['reassigned key', [`let { privateKey } = ${gen};`, 'privateKey = other;', 'sign(null, d, privateKey); // <-']],
    ['late assignment', ['let k;', `k = ${gen}.privateKey;`, 'sign(null, d, k); // <-']],
    ['redeclared var', [`var k = ${gen}.privateKey;`, "var k = load();", 'sign(null, d, k); // <-']],
    ['mutated pair', [`const kp = ${gen};`, 'kp.privateKey = other;', 'sign(null, d, kp.privateKey); // <-']],
    ['conditional key', [`const { privateKey } = ${gen};`, 'sign(null, d, x ? privateKey : other); // <-']],
    ['dynamic key type', ['const { privateKey } = generateKeyPairSync(process.env.T);', 'sign(null, d, privateKey); // <-']],
    ['unknown key type', ["const { privateKey } = generateKeyPairSync('foo');", 'sign(null, d, privateKey); // <-']],
    ['key agreement key', ["const { privateKey } = generateKeyPairSync('x25519');", 'sign(null, d, privateKey); // <-']],
    ['member chain', [`const kp = ${gen};`, 'sign(null, d, kp.privateKey.foo); // <-']],
    ['wrong member', [`const kp = ${gen};`, 'sign(null, d, kp.secret); // <-']],
    ['whole pair', [`const kp = ${gen};`, 'sign(null, d, kp); // <-']],
    ['binding default', [`const { privateKey = other } = ${gen};`, 'sign(null, d, privateKey); // <-']],
    ['reassigned callback parameter', ["generateKeyPair('ed25519', (e, pub, priv) => {", '  priv = other;', '  sign(null, d, priv); // <-', '});']],
    ['explicit digest', [`const { privateKey } = ${gen};`, "sign('sha256', d, privateKey); // <-"]],
    ['unknown algorithm argument', [`const { privateKey } = ${gen};`, 'sign(alg, d, privateKey); // <-']],
    ['self reference', ['const k = createPublicKey(k);', 'sign(null, d, k); // <-']],
  ])('%s', (_name, lines) => {
    expect(at(lines)).toEqual(U);
  });

  it('a same-named local generateKeyPairSync is not trusted', () => {
    const src = [
      "const crypto = require('crypto');",
      "function generateKeyPairSync() { return { privateKey: load() }; }",
      "const { privateKey } = generateKeyPairSync('ed25519');",
      'crypto.sign(null, d, privateKey);',
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:4 UNRESOLVED unresolved']);
  });
});
