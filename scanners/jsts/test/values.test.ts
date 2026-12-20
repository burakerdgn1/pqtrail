// Static value resolution: the ordinary ways in which code passes an algorithm name or
// an options object to a call, and the neighbouring cases that must stay UNRESOLVED.
import { describe, expect, it } from 'vitest';
import { found, makeRepo, scanSource } from './helpers.js';

/** Names on the lines marked `// <-` of the main file. */
function names(files: Record<string, string[]>, main: string): string[] {
  const root = makeRepo(Object.fromEntries(Object.entries(files).map(([f, l]) => [f, `${l.join('\n')}\n`])));
  const marked = files[main]!.flatMap((l, i) => (l.includes('// <-') ? [`${main}:${i + 1} `] : []));
  return found(root).flatMap((t) => (marked.some((m) => t.startsWith(m)) ? [t.replace(/^\S+ /, '').replace(/ (?:un)?resolved$/, '')] : []));
}
const ts = (...lines: string[]): string[] => names({ 'main.ts': ["import * as crypto from 'node:crypto';", ...lines] }, 'main.ts');
const js = (...lines: string[]): string[] => names({ 'main.js': ["const crypto = require('crypto');", ...lines] }, 'main.js');
const U = ['UNRESOLVED'];
const H = (e: string): string => `crypto.createHash(${e}); // <-`;

describe('constants from other project files', () => {
  const main = (imp: string, use: string): string[] => ["const crypto = require('crypto');", imp, H(use)];
  const esm = (imp: string, use: string): string[] => ["import crypto from 'node:crypto';", imp, H(use)];
  it.each<[string, Record<string, string[]>, string]>([
    ['module.exports object', { 'c.js': ["module.exports = { ALG: 'sha256' };"], 'main.js': main("const { ALG } = require('./c');", 'ALG') }, 'SHA-256'],
    ['whole required module', { 'c.js': ["module.exports = { ALG: 'sha256' };"], 'main.js': main("const c = require('./c');", 'c.ALG') }, 'SHA-256'],
    ['inline require', { 'c.js': ["exports.ALG = 'sha256';"], 'main.js': main('', "require('./c').ALG") }, 'SHA-256'],
    ['exports.X', { 'c.js': ["exports.ALG = 'sha384';"], 'main.js': main("const c = require('./c.js');", 'c.ALG') }, 'SHA-384'],
    ['module.exports.X', { 'c.js': ["module.exports.ALG = 'sha1';"], 'main.js': main("const { ALG: a } = require('./c');", 'a') }, 'SHA-1'],
    ['module.exports = string', { 'c.js': ["module.exports = 'sha512';"], 'main.js': main("const alg = require('./c');", 'alg') }, 'SHA-512'],
    ['exported variable by shorthand', { 'c.js': ["const ALG = 'md5';", 'module.exports = { ALG };'], 'main.js': main("const { ALG } = require('./c');", 'ALG') }, 'MD5'],
    ['directory index', { 'cfg/index.js': ["exports.ALG = 'sha256';"], 'main.js': main("const { ALG } = require('./cfg');", 'ALG') }, 'SHA-256'],
    ['parent directory', { 'c.js': ["exports.ALG = 'sha256';"], 'lib/main.js': main("const { ALG } = require('../c');", 'ALG') }, 'SHA-256'],
    ['nested object', { 'c.js': ["module.exports = { crypto: { hash: 'sha256' } };"], 'main.js': main("const c = require('./c');", 'c.crypto.hash') }, 'SHA-256'],
    ['namespace import', { 'c.ts': ["export const ALG = 'sha256';"], 'main.ts': esm("import * as c from './c';", 'c.ALG') }, 'SHA-256'],
    ['default export object', { 'c.ts': ["export default { alg: 'sha256' };"], 'main.ts': esm("import c from './c';", 'c.alg') }, 'SHA-256'],
    ['default export of a const', { 'c.ts': ["const C = { alg: 'sha256' } as const;", 'export default C;'], 'main.ts': esm("import c from './c.js';", 'c.alg') }, 'SHA-256'],
    ['default export string', { 'c.mjs': ["export default 'sha256';"], 'main.mjs': esm("import c from './c.mjs';", 'c') }, 'SHA-256'],
    ['export list with rename', { 'c.ts': ["const A = 'sha256';", 'export { A as ALG };'], 'main.ts': esm("import { ALG } from './c';", 'ALG') }, 'SHA-256'],
    ['export *', { 'c.ts': ["export const ALG = 'sha256';"], 'b.ts': ["export * from './c';"], 'main.ts': esm("import { ALG } from './b';", 'ALG') }, 'SHA-256'],
    ['export * as', { 'c.ts': ["export const ALG = 'sha256';"], 'b.ts': ["export * as cfg from './c';"], 'main.ts': esm("import { cfg } from './b';", 'cfg.ALG') }, 'SHA-256'],
    ['import = require', { 'c.ts': ["const c = { alg: 'sha256' };", 'export = c;'], 'main.ts': esm("import c = require('./c');", 'c.alg') }, 'SHA-256'],
    ['imported enum', { 'c.ts': ["export enum Alg { H = 'sha256' }"], 'main.ts': esm("import { Alg } from './c';", 'Alg.H') }, 'SHA-256'],
    ['imported class', { 'c.ts': ["export class C { static readonly ALG = 'sha256'; }"], 'main.ts': esm("import { C } from './c';", 'C.ALG') }, 'SHA-256'],
    ['dynamic import', { 'c.mjs': ["export const ALG = 'sha256';"], 'main.mjs': esm("const { ALG } = await import('./c.mjs');", 'ALG') }, 'SHA-256'],

    ['conditional export', { 'c.js': ["if (x) exports.ALG = 'sha256';"], 'main.js': main("const { ALG } = require('./c');", 'ALG') }, 'UNRESOLVED'],
    ['export written twice', { 'c.js': ["exports.ALG = 'md5';", "exports.ALG = 'sha256';"], 'main.js': main("const { ALG } = require('./c');", 'ALG') }, 'UNRESOLVED'],
    ['export let reassigned', { 'c.ts': ["export let ALG = 'md5';", "ALG = 'sha1';"], 'main.ts': esm("import { ALG } from './c';", 'ALG') }, 'UNRESOLVED'],
    ['npm package', { 'main.js': main("const { ALG } = require('cfg');", 'ALG') }, 'UNRESOLVED'],
    ['circular modules', { 'c.js': ["module.exports = require('./d');"], 'd.js': ["module.exports = require('./c');"], 'main.js': main("const { ALG } = require('./c');", 'ALG') }, 'UNRESOLVED'],
  ])('%s', (_n, files, want) => {
    const entry = Object.keys(files).find((f) => /(^|\/)main\./.test(f))!;
    expect(names(files, entry)).toEqual([want]);
  });
});

describe('objects and arrays', () => {
  it.each<[string, string[], string[]]>([
    ['spread', ["const B = { h: 'md5', k: 1 };", "const C = { ...B, h: 'sha256' };", H('C.h')], ['SHA-256']],
    ['inherited through a spread', ["const B = { h: 'md5' };", 'const C = { ...B, k: 1 };', H('C.h')], ['MD5']],
    ['overridden by a spread', ["const B = { h: 'md5' };", "const C = { h: 'sha256', ...B };", H('C.h')], ['MD5']],
    ['spread of a parameter after it', ["function f(o) { const C = { h: 'sha256', ...o };", H('C.h'), '}'], U],
    ['spread of a parameter before it', ["function f(o) { const C = { ...o, h: 'sha256' };", H('C.h'), '}'], ['SHA-256']],
    ['Object.freeze', ["const C = Object.freeze({ h: 'sha256' });", H('C.h')], ['SHA-256']],
    ['nested Object.freeze', ["const C = Object.freeze({ a: Object.freeze({ h: 'sha256' }) });", H('C.a.h')], ['SHA-256']],
    ['Object.assign', ["const C = Object.assign({}, { h: 'md5' }, { h: 'sha256' });", H('C.h')], ['SHA-256']],
    ['Object.assign with an unknown source', ["const C = Object.assign({ h: 'md5' }, opts);", H('C.h')], U],
    ['computed constant key', ["const K = 'h';", "const C = { [K]: 'sha256' };", H('C[K]')], ['SHA-256']],
    ['lookup with a dynamic key', ["const C = { a: 'md5', b: 'sha256' };", H('C[x]')], U],
    ['array element', ["const L = ['md5', 'sha256'];", H('L[1]')], ['SHA-256']],
    ['array destructuring', ["const [, h] = ['md5', 'sha256'];", H('h')], ['SHA-256']],
    ['nested destructuring', ["const C = { a: { h: 'sha256' } };", 'const { a: { h } } = C;', H('h')], ['SHA-256']],
    ['destructuring default, key absent', ["const C = { k: 1 };", "const { h = 'sha256' } = C;", H('h')], ['SHA-256']],
    ['destructuring default, key present', ["const C = { h: 'md5' };", "const { h = 'sha256' } = C;", H('h')], ['MD5']],
    ['destructuring default, source unknown', ["const { HASH = 'sha256' } = process.env;", H('HASH')], U],
    ['rest binding', ["const { k, ...rest } = { k: 1, h: 'sha256' };", H('rest.h')], ['SHA-256']],
    ['Array.prototype.at', ["const L = ['md5', 'sha256'];", H('L.at(-1)')], ['SHA-256']],
    ['Map lookup', ["const M = new Map([['a', 'md5'], ['b', 'sha256']]);", H("M.get('b')")], ['SHA-256']],
    ['Map changed', ["const M = new Map([['a', 'md5']]);", "M.set('a', x);", H("M.get('a')")], U],
    ['Map lookup with a dynamic key', ["const M = new Map([['a', 'md5']]);", H('M.get(x)')], U],
    ['constant getter', ["const C = { get h() { return 'sha256'; } };", H('C.h')], ['SHA-256']],
    ['conditional spread', ["const C = { h: 'sha256', ...(x ? { h: 'md5' } : {}) };", H('C.h')], U],
    ['property set later', ["const C = { h: 'sha256' };", "if (x) C.h = 'md5';", H('C.h')], U],
    ['deleted property', ["const C = { h: 'sha256' };", 'delete C.h;', H('C.h')], U],
    ['array changed', ["const L = ['sha256'];", "L[0] = 'md5';", H('L[0]')], U],
    ['method of the object', ["const C = { h: 'sha256', run(d) { return", H('this.h'), '} };'], ['SHA-256']],
    ['method that changes the object', ["const C = { h: 'sha256', set(x) { this.h = x; } };", H('C.h')], U],
    ['two var declarations', ["var h = 'md5';", "var h = 'sha256';", H('h')], U],
  ])('%s', (_n, lines, want) => {
    expect(js(...lines)).toEqual(want);
  });
});

describe('enums, namespaces and classes', () => {
  it.each<[string, string[], string[]]>([
    ['enum', ["enum A { H = 'sha256' }", H('A.H')], ['SHA-256']],
    ['enum, bracket access', ["enum A { H = 'sha256' }", H("A['H']")], ['SHA-256']],
    ['const enum', ["const enum A { H = 'sha256' }", H('A.H')], ['SHA-256']],
    ['numeric enum', ['enum B { L = 2048 }', "crypto.generateKeyPairSync('rsa', { modulusLength: B.L }); // <-"], ['RSA-2048']],
    ['namespace', ["namespace C { export const H = 'sha256'; }", H('C.H')], ['SHA-256']],
    ['satisfies', ["const C = { h: 'sha256' } satisfies Record<string, string>;", H('C.h')], ['SHA-256']],
    ['static field', ["class C { static H = 'sha256'; }", H('C.H')], ['SHA-256']],
    ['static private field', ["class C { static #H = 'sha256'; f() { ", H('C.#H'), '} }'], ['SHA-256']],
    ['static field through this', ["class C { static H = 'sha256'; static f() { ", H('this.H'), '} }'], ['SHA-256']],
    ['readonly field', ["class C { private readonly h = 'sha256'; f() { ", H('this.h'), '} }'], ['SHA-256']],
    ['private #field', ["class C { #h = 'sha256'; f() { ", H('this.#h'), '} }'], ['SHA-256']],
    ['field set in the constructor', ['class C { private h: string; constructor() {', " this.h = 'sha256'; }", 'f() {', H('this.h'), '} }'], ['SHA-256']],
    ['object field', ["class C { private readonly o = { h: 'sha256' }; f() { ", H('this.o.h'), '} }'], ['SHA-256']],
    ['constant getter', ["class C { static get H() { return 'sha256'; } }", H('C.H')], ['SHA-256']],
    ['inherited field', ["class B { protected readonly h = 'sha256'; }", 'class C extends B { f() {', H('this.h'), '} }'], ['SHA-256']],
    ['field of a new instance', ["class C { readonly h = 'sha256'; }", 'const c = new C();', H('c.h')], ['SHA-256']],
    ['arrow function inside a method', ["class C { #h = 'sha256'; f(l) { return l.map(() => {", H('this.#h'), '}); } }'], ['SHA-256']],

    ['this.constructor', ["class C { static H = 'sha256'; f() {", H('this.constructor.H'), '} }'], ['SHA-256']],
    ['constructor parameter', ['class C { constructor(private readonly h: string) {} f() {', H('this.h'), '} }'], U],
    ['constructor parameter default', ["class C { constructor(private readonly h = 'sha256') {} f() {", H('this.h'), '} }'], U],
    ['field set from a parameter', ['class C { private h: string; constructor(h: string) { this.h = h; } f() {', H('this.h'), '} }'], U],
    ['field set conditionally', ["class C { private h: string; constructor() { if (x) this.h = 'md5'; } f() {", H('this.h'), '} }'], U],
    ['field with a setter method', ["class C { private h = 'sha256'; use(x: string) { this.h = x; } f() {", H('this.h'), '} }'], U],
    ['public field written outside', ["class C { h = 'sha256'; f() {", H('this.h'), '} }', "const c = new C(); c.h = 'md5';"], U],
    ['overridden field', ["class B { protected h = 'sha256'; f() {", H('this.h'), '} }', "class D extends B { protected h = 'md5'; }"], U],
    ['this of a plain function', ["class C { #a = 1; h = 'sha256'; f() { return function () {", H('this.h'), '}; } }'], U],
  ])('%s', (_n, lines, want) => {
    expect(ts(...lines)).toEqual(want);
  });

  it('works in plain JavaScript classes', () => {
    expect(js("class C { constructor() {", "this.alg = 'aes-256-gcm';", '} enc(k, iv) {', 'return crypto.createCipheriv(this.alg, k, iv); // <-', '} }')).toEqual(['AES-256-GCM']);
  });
});

describe('numbers', () => {
  it.each(['2 ** 11', '256 * 8', '1 << 11', '4096 / 2', '2_048', '+"2048"', 'Number("2048")'])('modulusLength: %s', (e) => {
    expect(js(`crypto.generateKeyPairSync('rsa', { modulusLength: ${e} }); // <-`)).toEqual(['RSA-2048']);
  });
});

describe('text operations', () => {
  it.each<[string, string]>([
    ["'SHA256'.toLowerCase()", 'SHA-256'],
    ["['sha', '256'].join('')", 'SHA-256'],
    ["'sha-256'.replace('-', '')", 'SHA-256'],
    ["'sha'.concat(256)", 'SHA-256'],
    ["String('sha256')", 'SHA-256'],
    ["`${'RSA-SHA256'.slice(4)}`", 'SHA-256'],
    ["A || 'sha256'", 'MD5'],
    ["N ?? 'sha256'", 'SHA-256'],
    ["process.env.X || 'sha256'", 'UNRESOLVED'],
    ["x ? 'sha256' : 'md5'", 'UNRESOLVED'],
    ["pick('sha256')", 'UNRESOLVED'],
    ["x.toLowerCase()", 'UNRESOLVED'],
    ["'sha256'.replace(/2/, x)", 'UNRESOLVED'],
  ])('createHash(%s) -> %s', (e, want) => {
    expect(js("const A = 'md5', N = null;", H(e))).toEqual([want]);
  });
});

describe('how the API itself is reached', () => {
  const one = (want: string, ...lines: string[]): void => expect(scanSource(`${lines.join('\n')}\n`, 'a.js').map((t) => t.split(' ')[1])).toEqual([want]);
  it.each<[string, string, string[]]>([
    ['util.promisify', 'PBKDF2-HMAC-SHA-512', ["const { promisify } = require('util');", "const { pbkdf2 } = require('crypto');", 'const p = promisify(pbkdf2);', "p(a, b, 1, 64, 'sha512');"]],
    ['promisify of a namespace member', 'scrypt', ["import util from 'node:util';", "import crypto from 'crypto';", 'const s = util.promisify(crypto.scrypt);', 'await s(a, b, 64);']],
    ['bind', 'SHA-256', ['const d = crypto.subtle.digest.bind(crypto.subtle);', "d('SHA-256', x);"]],
    ['call', 'MD5', ["const c = require('crypto');", "c.createHash.call(c, 'md5');"]],
    ['comma callee of compiled code', 'SHA-256', ['const crypto_1 = require("crypto");', '(0, crypto_1.createHash)("sha256");']],
    ['__importDefault', 'SHA-256', ['const crypto_1 = __importDefault(require("crypto"));', 'crypto_1.default.createHash("sha256");']],
    ['__importStar defined in the file', 'SHA-256', ['var __importStar = (this && this.__importStar) || function (m) { return m; };', 'const c = __importStar(require("crypto"));', 'c.createHash("sha256");']],
    ['createRequire', 'SHA-256', ["import { createRequire } from 'node:module';", 'const require = createRequire(import.meta.url);', "const c = require('crypto');", "c.createHash('sha256');"]],
    ['optional crypto', 'SHA-256', ['let crypto;', "try { crypto = require('node:crypto'); } catch (e) { log(e); }", "crypto.createHash('sha256');"]],
    ['process.getBuiltinModule', 'SHA-256', ["process.getBuiltinModule('node:crypto').createHash('sha256');"]],
    ['universal WebCrypto with ??', 'SHA-256', ["const c = globalThis.crypto ?? require('crypto').webcrypto;", "c.subtle.digest('SHA-256', d);"]],
    ['universal WebCrypto with a condition', 'SHA-256', ["const { subtle } = typeof window === 'undefined' ? require('crypto').webcrypto : window.crypto;", "subtle.digest('SHA-256', d);"]],
    ['crypto || msCrypto', 'SHA-256', ['const c = window.crypto || window.msCrypto;', "c.subtle.digest('SHA-256', d);"]],
    ['prefixed subtle', 'SHA-256', ['const s = window.crypto.subtle || window.crypto.webkitSubtle;', "s.digest('SHA-256', d);"]],
    ['null, then required', 'SHA-256', ['let c = null;', "try { c = require('crypto'); } catch {}", "c.createHash('sha256');"]],
    ['reassigned jose builder', 'ECDSA-P-256', ["import { SignJWT } from 'jose';", 'let t = new SignJWT(p).setIssuedAt();', "if (x) t = t.setIssuer('i');", "t = t.setProtectedHeader({ alg: 'ES256' });"]],
    ['import().then', 'SHA-256', ["import('node:crypto').then(({ createHash }) => createHash('sha256'));"]],
    ['await import, default', 'SHA-256', ["const c = (await import('node:crypto')).default;", "c.createHash('sha256');"]],
    ['object that carries functions', 'SHA-256', ["const { createHash } = require('crypto');", 'const deps = { hash: createHash };', "deps.hash('sha256');"]],
    ['class field', 'SHA-256', ['class A { subtle = globalThis.crypto.subtle; f(d) { return this.subtle.digest("SHA-256", d); } }']],
    ['optional chaining', 'SHA-256', ["globalThis.crypto?.subtle?.digest('SHA-256', d);"]],
  ])('%s', (_n, want, lines) => one(want, ...lines));

  it('through a project module', () => {
    const use = (imp: string): string[] => [imp, "c.createHash('sha256'); // <-"];
    expect(names({ 'lib.js': ["module.exports = require('crypto');"], 'm.js': use("const c = require('./lib');") }, 'm.js')).toEqual(['SHA-256']);
    expect(names({ 'lib.ts': ["import crypto from 'crypto';", 'export { crypto };'], 'm.ts': use("import { crypto as c } from './lib';") }, 'm.ts')).toEqual(['SHA-256']);
    expect(names({ 'lib.ts': ["import crypto from 'crypto';", 'export default crypto;'], 'm.ts': use("import c from './lib';") }, 'm.ts')).toEqual(['SHA-256']);
    expect(names({ 'lib.ts': ["export * from 'node:crypto';"], 'm.ts': use("import * as c from './lib';") }, 'm.ts')).toEqual(['SHA-256']);
  });

  it('is not confused by look-alikes', () => {
    const src = [
      "const { promisify } = require('./util');",
      "const { pbkdf2 } = require('crypto');",
      "promisify(pbkdf2)(a, b, 1, 64, 'sha512');",
      'function wrap(crypto) { return crypto.createHash("md5"); }',
      'const o = { createHash() {} }; o.createHash("md5");',
      "const x = flag ? require('crypto') : { createHash: fake }; ",
      "const u = { crypto: { subtle: { digest() {} } } }; u.crypto.subtle.digest('SHA-1', d);",
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual([]);
  });
});

describe('hostile input', () => {
  it('cycles end', () => {
    expect(js('const a = b, b = a;', H('a'))).toEqual(U);
    expect(js('const o = { ...p }, p = { ...o };', H('o.h'))).toEqual(U);
    expect(js('class A extends B { } class B extends A { }', H('new A().h'))).toEqual(U);
    expect(js('let a = {}, b = a; a = b; b = a; const c = { h: b };', H('c.h.x'))).toEqual(U);
  });
  it('long alias chains and wide call graphs are bounded', () => {
    const t0 = Date.now();
    const n = 1500;
    const chain = Array.from({ length: n }, (_, i) => `const o${i + 1} = o${i};`);
    js("const o0 = { h: 'md5' };", ...chain, H(`o${n}.h`), H('o0.h'));
    const fns = Array.from({ length: n }, (_, i) => `function f${i}(o) { f${(i * 7 + 1) % n}(o); f${(i * 3 + 2) % n}(o); }`);
    js(...fns, "const o = { h: 'md5' }; f0(o);", H('o.h'));
    expect(Date.now() - t0).toBeLessThan(4000);
  });
});
