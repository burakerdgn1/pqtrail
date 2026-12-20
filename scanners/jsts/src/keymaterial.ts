// Key lengths known from the code (CONVENTIONS section 11.3). The sources below evaluate
// to a `bytes` value, so bindings, objects and exports carry them like constants. Return
// values of project functions are never followed for this.

import ts from 'typescript';
import { unwrap, type Analyzer, type Val } from './analyzer.js';
import { NODE_CRYPTO_COMPATIBLE, type Origin } from './origins.js';

export type BytesKind = 'buffer' | 'u8' | 'arraybuffer' | 'binstr' | 'wordarray' | 'cryptokey';
export type Bytes = Extract<Val, { k: 'bytes' }>;

const MAX_BYTES = 1 << 20;
const AES_BYTES = new Set([16, 24, 32]);

function bytes(of: BytesKind, n: number | undefined, made: ts.Expression): Bytes | undefined {
  return n !== undefined && Number.isInteger(n) && n >= 0 && n <= MAX_BYTES ? { k: 'bytes', of, n, made } : undefined;
}

/** The global Buffer, or `Buffer` imported from the buffer module. */
function isBuffer(an: Analyzer, e: ts.Expression): boolean {
  if (!ts.isIdentifier(e) || e.text !== 'Buffer') return false;
  const { decl } = an.declarationOf(e);
  if (!decl) return true;
  let n: ts.Node = decl;
  while (!ts.isSourceFile(n)) {
    const spec = ts.isImportDeclaration(n) ? n.moduleSpecifier : ts.isVariableDeclaration(n) && n.initializer && ts.isCallExpression(n.initializer) ? n.initializer.arguments[0] : undefined;
    if (spec && ts.isStringLiteral(spec)) return spec.text === 'buffer' || spec.text === 'node:buffer';
    n = n.parent;
  }
  return false;
}

/** `new TextEncoder()`, also through a const. */
function isTextEncoder(an: Analyzer, e: ts.Expression): boolean {
  let x = unwrap(e);
  if (ts.isIdentifier(x)) {
    const { decl, sym } = an.declarationOf(x);
    if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer || !an.isStableBinding(decl, sym)) return false;
    x = unwrap(decl.initializer);
  }
  if (!ts.isNewExpression(x) || !ts.isIdentifier(x.expression) || x.expression.text !== 'TextEncoder') return false;
  // The global, or the class imported from node:util; not a class of the project.
  let n: ts.Node | undefined = an.declarationOf(x.expression).decl;
  while (n && !ts.isImportDeclaration(n) && !ts.isVariableDeclaration(n) && !ts.isClassLike(n)) n = n.parent;
  return !n || /['"](?:node:)?util['"]/.test(n.getText());
}

/** Length of `text` decoded as `encoding`; undefined unless the text is strictly valid. */
function decodedLength(text: string, encoding: string): number | undefined {
  switch (encoding.toLowerCase()) {
    case 'hex':
      return /^(?:[0-9a-fA-F]{2})*$/.test(text) ? text.length / 2 : undefined;
    case 'base64':
      return /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==)?|[A-Za-z0-9+/]{3}=?)?$/.test(text) ? Buffer.from(text, 'base64').length : undefined;
    case 'utf8':
    case 'utf-8':
      return Buffer.byteLength(text, 'utf8');
  }
  return undefined;
}

/** `new Uint8Array(n)`. */
export function bytesOfNew(an: Analyzer, e: ts.NewExpression): Bytes | undefined {
  if (!an.isGlobal(unwrap(e.expression), 'Uint8Array') || e.arguments?.length !== 1) return undefined;
  return bytes('u8', an.num(e.arguments[0]), e);
}

/** `slice` / `subarray` with constant bounds and `toString('latin1')` of known bytes. */
function derived(an: Analyzer, e: ts.CallExpression, method: string, base: Bytes): Bytes | undefined {
  if (method === 'toString') {
    const enc = e.arguments.length === 1 ? an.str(e.arguments[0]) : undefined;
    return base.of === 'buffer' && (enc === 'binary' || enc === 'latin1') ? bytes('binstr', base.n, e) : undefined;
  }
  if (base.of === 'wordarray' || base.of === 'cryptokey' || e.arguments.length > 2) return undefined;
  if (method === 'subarray' && base.of !== 'buffer' && base.of !== 'u8') return undefined;
  const bounds: number[] = [];
  for (const a of e.arguments) {
    const n = an.num(a);
    if (n === undefined || !Number.isInteger(n)) return undefined;
    bounds.push(n);
  }
  const clamp = (i: number): number => (i < 0 ? Math.max(base.n + i, 0) : Math.min(i, base.n));
  const from = clamp(bounds[0] ?? 0);
  return bytes(base.of, Math.max(clamp(bounds[1] ?? base.n) - from, 0), e);
}

/** A library call that produces key material of a length fixed by its arguments. */
function produced(an: Analyzer, e: ts.CallExpression, o: Origin): Bytes | undefined {
  const args = an.argumentsOf(e.arguments);
  const path = o.path.join('.');
  const count = (i: number): number | undefined => an.num(args[i]);
  if (NODE_CRYPTO_COMPATIBLE.has(o.mod)) {
    switch (path) {
      case 'randomBytes':
      case 'pseudoRandomBytes':
        return args.length === 1 ? bytes('buffer', count(0), e) : undefined;
      case 'pbkdf2Sync':
        return bytes('buffer', count(3), e);
      case 'scryptSync':
        return bytes('buffer', count(2), e);
      case 'hkdfSync':
        return bytes('arraybuffer', count(4), e);
    }
  }
  if ((o.mod === 'webcrypto' || NODE_CRYPTO_COMPATIBLE.has(o.mod)) && path === 'getRandomValues') {
    const v = args[0] && an.evaluate(args[0]);
    return v?.k === 'bytes' && v.of === 'u8' ? v : undefined;
  }
  if ((o.mod === '@noble/hashes' || o.mod === '@noble/ciphers' || o.mod === '@noble/post-quantum' || o.mod === 'tweetnacl') && path === 'randomBytes') {
    return args.length === 1 ? bytes('u8', count(0), e) : undefined;
  }
  if (o.mod === 'node-forge') {
    if (path === 'random.getBytesSync' || path === 'random.getBytes') return args.length === 1 ? bytes('binstr', count(0), e) : undefined;
    // With a callback these return nothing.
    if ((path === 'pkcs5.pbkdf2' || path === 'pbkdf2') && args.length <= 5) {
      const last = args[4] && an.evaluate(args[4]);
      return last?.k === 'func' ? undefined : bytes('binstr', count(3), e);
    }
    if (path === 'util.hexToBytes') {
      const s = an.str(args[0]);
      return s === undefined ? undefined : bytes('binstr', decodedLength(s, 'hex'), e);
    }
  }
  if (o.mod === 'crypto-js') {
    if (path === 'lib.WordArray.random') return bytes('wordarray', count(0), e);
    if (path === 'PBKDF2') {
      const opts = args[2] && an.evaluate(args[2]);
      const words = opts?.k === 'obj' ? an.getProp(opts, 'keySize') : undefined;
      const v = words?.present ? words.value : undefined;
      return v?.k === 'num' ? bytes('wordarray', v.v * 4, e) : undefined;
    }
    const enc = /^enc\.(Hex|Base64|Utf8)\.parse$/.exec(path)?.[1];
    const s = enc ? an.str(args[0]) : undefined;
    return s === undefined ? undefined : bytes('wordarray', decodedLength(s, enc!), e);
  }
  return undefined;
}

/** Key material returned by a call, if its length is certain. */
export function bytesOfCall(an: Analyzer, e: ts.CallExpression): Bytes | undefined {
  const callee = unwrap(e.expression);
  if (ts.isPropertyAccessExpression(callee)) {
    const name = callee.name.text;
    const receiver = unwrap(callee.expression);
    if ((name === 'from' || name === 'alloc') && isBuffer(an, receiver)) {
      const [a, b] = e.arguments;
      if (name === 'alloc') return a && bytes('buffer', an.num(a), e);
      const s = an.str(a);
      const encoding = b ? an.str(b) : 'utf8';
      return s === undefined || encoding === undefined ? undefined : bytes('buffer', decodedLength(s, encoding), e);
    }
    if (name === 'encode' && isTextEncoder(an, receiver)) {
      const s = an.str(e.arguments[0]);
      return s === undefined ? undefined : bytes('u8', Buffer.byteLength(s, 'utf8'), e);
    }
    if (name === 'slice' || name === 'subarray' || name === 'toString') {
      const base = an.evaluate(receiver);
      if (base?.k === 'bytes') return derived(an, e, name, base);
    }
  }
  const o = an.originOf(callee);
  return o && produced(an, e, o);
}

/** `await subtle.generateKey / importKey / deriveKey` of an AES key with a certain length. */
export function subtleKey(an: Analyzer, e: ts.CallExpression): Bytes | undefined {
  const o = an.originOf(e.expression);
  if (o?.mod !== 'webcrypto' || o.path.length !== 2 || o.path[0] !== 'subtle') return undefined;
  const args = an.argumentsOf(e.arguments);
  const isAes = (alg: Val | undefined): boolean => {
    const name = alg?.k === 'str' ? alg : alg?.k === 'obj' ? propOf(an, alg, 'name') : undefined;
    return name?.k === 'str' && name.v.toUpperCase().startsWith('AES-');
  };
  const stated = (i: number): Bytes | undefined => {
    const alg = args[i] && an.evaluate(args[i]);
    const length = isAes(alg) ? propOf(an, alg, 'length') : undefined;
    return length?.k === 'num' ? bytes('cryptokey', length.v / 8, e) : undefined;
  };
  switch (o.path[1]) {
    case 'generateKey':
      return stated(0);
    case 'deriveKey':
      return stated(2);
    case 'importKey': {
      const format = an.str(args[0]);
      if ((format !== 'raw' && format !== 'raw-secret') || !args[2] || !isAes(an.evaluate(args[2]))) return undefined;
      const data = args[1] && an.evaluate(args[1]);
      return data?.k === 'bytes' && (data.of === 'u8' || data.of === 'buffer' || data.of === 'arraybuffer') ? bytes('cryptokey', data.n, e) : undefined;
    }
  }
  return undefined;
}

function propOf(an: Analyzer, obj: Val | undefined, key: string): Val | undefined {
  const r = an.getProp(obj, key);
  return r.present ? r.value : undefined;
}

/** AES key size in bits of the material in `v`, if it is one of the given kinds. */
export function aesBits(an: Analyzer, v: Val | undefined, kinds: readonly BytesKind[]): number | undefined {
  if (v?.k !== 'bytes' || !kinds.includes(v.of) || !AES_BYTES.has(v.n)) return undefined;
  // A WordArray can be changed in place (concat, sigBytes).
  return v.of === 'wordarray' && an.effects.mayBeModified(v.made) ? undefined : v.n * 8;
}
