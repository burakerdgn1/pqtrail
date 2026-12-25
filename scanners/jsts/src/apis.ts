// API catalogue: maps a resolved callee origin plus its arguments to crypto assets.
// Implements the "What is counted, per API" table of corpus/jsts/CONVENTIONS.md.

import ts from 'typescript';
import * as A from './algorithms.js';
import type { Asset } from './algorithms.js';
import { prop, propNum, propStr, unwrap, type Analyzer, type Origin, type Val } from './analyzer.js';
import { agreementKey, dhBits, signingKey } from './keys.js';
import { aesBits, type BytesKind } from './keymaterial.js';
import { detectLibrary } from './libs.js';
import { detectTls } from './tls.js';
import { NODE_CRYPTO_COMPATIBLE } from './origins.js';

export interface Detection {
  api: string;
  assets: Asset[];
}

export type Args = readonly ts.Expression[];

export function one(api: string, asset: Asset): Detection {
  return { api, assets: [asset] };
}

// ---- node:crypto ----------------------------------------------------------------------------

const NODE_RANDOM = new Set(['randomBytes', 'randomFill', 'randomFillSync', 'getRandomValues', 'pseudoRandomBytes', 'prng', 'rng']);

function nodeCrypto(an: Analyzer, mod: string, name: string, args: Args): Detection | undefined {
  const api = `${mod}.${name}`;
  switch (name) {
    case 'createHash':
    case 'hash': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('hash') : A.hashAsset(s));
    }
    case 'createHmac': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('mac') : A.hmacAsset(s));
    }
    case 'createCipheriv':
    case 'createDecipheriv':
    case 'createCipher':
    case 'createDecipher': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('unknown') : A.nodeCipherAsset(s));
    }
    case 'createSign':
    case 'createVerify': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('signature') : nodeSignAlg(s));
    }
    case 'sign':
    case 'verify':
      return one(api, nodeOneShotAsset(an, args));
    case 'generateKeyPair':
    case 'generateKeyPairSync':
      return one(api, nodeKeyPair(an, args));
    case 'generateKey':
    case 'generateKeySync': {
      const type = an.str(args[0]);
      if (type === 'hmac') return one(api, A.hmacAsset());
      if (type === 'aes') {
        const len = propNum(an, args[1] ? an.evaluate(args[1]) : undefined, 'length');
        return one(api, A.aesKeyAsset(len));
      }
      return one(api, A.unresolved('unknown'));
    }
    case 'pbkdf2':
    case 'pbkdf2Sync': {
      const s = an.str(args[4]);
      return one(api, s === undefined ? A.unresolved('kdf') : A.pbkdf2Asset(s));
    }
    case 'scrypt':
    case 'scryptSync':
      return one(api, A.scryptAsset());
    case 'hkdf':
    case 'hkdfSync': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('kdf') : A.hkdfAsset(s));
    }
    case 'createDiffieHellman': {
      const v = args[0] ? an.evaluate(args[0]) : undefined;
      return one(api, v && v.k === 'num' ? A.dhAsset(v.v) : A.unresolved('key-agree'));
    }
    case 'getDiffieHellman':
    case 'createDiffieHellmanGroup': {
      const s = an.str(args[0]);
      const bits = s === undefined ? undefined : A.MODP_BITS[s.toLowerCase()];
      return one(api, bits === undefined ? A.unresolved('key-agree') : A.dhAsset(bits));
    }
    case 'createECDH': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('key-agree') : A.ecdhAsset(s));
    }
    case 'publicEncrypt':
    case 'privateDecrypt':
      return one(api, nodeRsaEncryption(an, args[0]));
    case 'privateEncrypt':
    case 'publicDecrypt':
      // PKCS#1 v1.5 type 1 padding without a digest: neither RSAES nor RSASSA.
      return one(api, args[0] && ts.isSpreadElement(args[0]) ? A.unresolved('pke') : A.rsaKeyAsset(undefined));
    case 'diffieHellman':
      return one(api, agreementAsset(agreementKey(an, args[0])));
    case 'encapsulate':
    case 'decapsulate': {
      const k = signingKey(an, args[0]);
      const asset = k && agreementAsset(k);
      return one(api, asset?.resolution === 'resolved' ? asset : A.unresolved('kem'));
    }
    case 'argon2':
    case 'argon2Sync': {
      const s = an.str(args[0]);
      return one(api, (s !== undefined && A.argon2Variant(s)) || A.unresolved('kdf'));
    }
  }
  if (NODE_RANDOM.has(name)) return one(api, A.csprngAsset());
  return undefined;
}

/** Padding constant of publicEncrypt / privateDecrypt: crypto.constants.X or its number. */
function rsaPadding(v: Val | undefined): string | undefined {
  if (v?.k === 'org' && v.o.path[0] === 'constants') return v.o.path[1];
  if (v?.k === 'num') return v.v === 1 ? 'RSA_PKCS1_PADDING' : v.v === 4 ? 'RSA_PKCS1_OAEP_PADDING' : undefined;
  return undefined;
}

/**
 * RSA encryption: the padding is an option next to the key, OAEP is the documented
 * default. A key argument that may be such an options object is unresolved.
 */
function nodeRsaEncryption(an: Analyzer, arg: ts.Expression | undefined): Asset {
  if (!arg) return A.unresolved('pke');
  const v = an.evaluate(arg);
  if (v?.k === 'obj') {
    const padding = prop(an, v, 'padding');
    if (padding === 'absent' || (padding && padding.k === 'undef')) return A.rsaOaepAsset();
    switch (rsaPadding(padding)) {
      case 'RSA_PKCS1_OAEP_PADDING':
        return A.rsaOaepAsset();
      case 'RSA_PKCS1_PADDING':
        return A.rsaPkcs1EncAsset();
      case 'RSA_NO_PADDING':
        return A.rsaKeyAsset(undefined);
    }
    return A.unresolved('pke');
  }
  return isPlainKey(an, arg, 0) ? A.rsaOaepAsset() : A.unresolved('pke');
}

const KEY_TYPE_NAMES = /^(?:string|Buffer|KeyObject|KeyLike|Uint8Array|crypto\.(?:KeyObject|KeyLike))$/;

/** The expression is certainly a key (PEM text, Buffer, KeyObject), not an options object. */
function isPlainKey(an: Analyzer, expr: ts.Expression, hops: number): boolean {
  const e = unwrap(expr);
  if (hops > 8) return false;
  const v = an.evaluate(e);
  // Key material of a known length is recognised by the rules below, like any other call.
  if (v && v.k !== 'bytes') return v.k === 'str';
  if (ts.isTemplateExpression(e)) return true;
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
    const base = unwrap(e.expression);
    if (ts.isPropertyAccessExpression(base) && base.name.text === 'env' && an.isGlobal(unwrap(base.expression), 'process')) return true;
    const member = an.accessKey(e);
    return (member === 'publicKey' || member === 'privateKey') && isKeyPair(an, e.expression, hops + 1);
  }
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.PlusToken) return true; // text
    return (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) && isPlainKey(an, e.left, hops + 1) && isPlainKey(an, e.right, hops + 1);
  }
  if (ts.isCallExpression(e)) {
    const o = an.originOf(e.expression);
    if (o) return o.mod === 'node:crypto' && (o.path[0] === 'createPublicKey' || o.path[0] === 'createPrivateKey');
    const callee = unwrap(e.expression);
    if (!ts.isPropertyAccessExpression(callee)) return ts.isIdentifier(callee) && callee.text === 'readFileSync';
    return callee.name.text === 'readFileSync' || (callee.name.text === 'from' && an.isGlobal(unwrap(callee.expression), 'Buffer'));
  }
  if (!ts.isIdentifier(e)) return false;
  const { decl, sym } = an.declarationOf(e);
  if (!decl || !sym) return false;
  if ((ts.isParameter(decl) || ts.isVariableDeclaration(decl)) && decl.type) {
    const types = ts.isUnionTypeNode(decl.type) ? [...decl.type.types] : [decl.type];
    if (types.every((t) => KEY_TYPE_NAMES.test(t.getText()))) return true;
  }
  if (ts.isVariableDeclaration(decl)) return decl.initializer !== undefined && an.isStableBinding(decl, sym) && isPlainKey(an, decl.initializer, hops + 1);
  if (ts.isBindingElement(decl) && an.isStableBinding(decl, sym)) {
    const key = decl.propertyName ?? decl.name;
    const holder = decl.parent.parent;
    if (!ts.isIdentifier(key) || (key.text !== 'publicKey' && key.text !== 'privateKey')) return false;
    return ts.isVariableDeclaration(holder) && holder.initializer !== undefined && isKeyPair(an, holder.initializer, hops + 1);
  }
  return false;
}

/** The expression is the result of generateKeyPairSync(). */
function isKeyPair(an: Analyzer, expr: ts.Expression, hops: number): boolean {
  const e = unwrap(expr);
  if (hops > 8) return false;
  if (ts.isCallExpression(e)) {
    const o = an.originOf(e.expression);
    return o !== undefined && o.mod === 'node:crypto' && o.path[0] === 'generateKeyPairSync' && !an.effects.mayChange(e, undefined);
  }
  if (!ts.isIdentifier(e)) return false;
  const { decl, sym } = an.declarationOf(e);
  return decl !== undefined && ts.isVariableDeclaration(decl) && decl.initializer !== undefined && an.isStableBinding(decl, sym) && isKeyPair(an, decl.initializer, hops + 1);
}

/** Key agreement or encapsulation with a key of a known type. */
function agreementAsset(key: { type: string; curve?: string | undefined; bits?: number | undefined } | undefined): Asset {
  switch (key?.type) {
    case 'x25519':
      return A.x25519Asset();
    case 'x448':
      return A.x448Asset();
    case 'ec':
      return A.ecdhAsset(key.curve);
    case 'dh':
      return A.dhAsset(key.bits);
  }
  return (key && key.type.startsWith('ml-kem-') && A.pqAsset(key.type)) || A.unresolved('key-agree');
}

function nodeSignAlg(raw: string): Asset {
  const s = raw.toLowerCase();
  let m = /^rsa-(.+)$/.exec(s);
  if (m && m[1] !== 'pss' && A.canonHash(m[1]!)) return A.rsaSigAsset('pkcs1', m[1]!);
  m = /^(.+)withrsaencryption$/.exec(s);
  if (m && A.canonHash(m[1]!)) return A.rsaSigAsset('pkcs1', m[1]!);
  if (/^ecdsa-with-/.test(s)) return A.ecdsaAsset();
  if (/^dsa(?:-sha|-with-sha|withsha|encryption)/.test(s)) return A.dsaAsset(undefined);
  // A bare digest ('SHA256') does not fix RSA vs. ECDSA vs. DSA.
  return A.unresolved('signature');
}

/** sign(null, data, key) / verify(null, data, key, sig): the key type fixes the scheme. */
function nodeOneShotAsset(an: Analyzer, args: Args): Asset {
  const alg = args[0] ? an.evaluate(args[0]) : undefined;
  const key = alg && (alg.k === 'null' || alg.k === 'undef') ? signingKey(an, args[2]) : undefined;
  switch (key?.type) {
    case 'ed25519':
      return A.ed25519Asset();
    case 'ed448':
      return A.ed448Asset();
    case 'ec':
      return A.ecdsaAsset(key.curve);
    case 'dsa':
      return A.dsaAsset(key.bits);
    case 'rsa':
      // PKCS#1 v1.5 is Node's default; an explicit padding option may select PSS.
      return key.paddingOverride ? A.unresolved('signature') : A.rsaSigAsset('pkcs1');
    case 'rsa-pss':
      return A.rsaSigAsset('pss');
  }
  // The same asset as the key generation call reports.
  if (key && /^(?:ml|slh)-dsa-/.test(key.type)) return A.pqAsset(key.type) ?? A.opaqueAsset(key.type, 'unknown');
  return A.unresolved('signature');
}

function nodeKeyPair(an: Analyzer, args: Args): Asset {
  const type = an.str(args[0]);
  if (type === undefined) return A.unresolved('unknown');
  const opts = args[1] ? an.evaluate(args[1]) : undefined;
  switch (type.toLowerCase()) {
    case 'rsa':
      return A.rsaKeyAsset(propNum(an, opts, 'modulusLength'));
    case 'rsa-pss':
      return A.rsaPssKeyAsset(propNum(an, opts, 'modulusLength'));
    case 'ec':
      return A.ecdsaAsset(propStr(an, opts, 'namedCurve'));
    case 'ed25519':
      return A.ed25519Asset();
    case 'ed448':
      return A.ed448Asset();
    case 'x25519':
      return A.x25519Asset();
    case 'x448':
      return A.x448Asset();
    case 'dsa':
      return A.dsaAsset(propNum(an, opts, 'modulusLength'));
    case 'dh':
      return A.dhAsset(dhBits(an, opts));
    default:
      return A.pqAsset(type) ?? A.opaqueAsset(type, 'unknown');
  }
}

// ---- WebCrypto --------------------------------------------------------------------------------

interface WebAlg {
  name: string; // upper-case
  obj: Val | undefined; // the dictionary, when given as an object
}

/** Algorithm identifier: a string or `{ name }`. undefined if not constant. */
function webAlg(an: Analyzer, e: ts.Expression | undefined): WebAlg | undefined {
  if (!e) return undefined;
  const v = an.evaluate(e);
  if (!v) return undefined;
  if (v.k === 'str') return { name: v.v.toUpperCase(), obj: undefined };
  if (v.k === 'obj') {
    const n = propStr(an, v, 'name');
    return n === undefined ? undefined : { name: n.toUpperCase(), obj: v };
  }
  return undefined;
}

/** `hash` member of a WebCrypto dictionary (string or `{ name }`). */
function webHash(an: Analyzer, alg: WebAlg): string | undefined {
  const h = prop(an, alg.obj, 'hash');
  if (h === 'absent' || !h) return undefined;
  if (h.k === 'str') return h.v;
  if (h.k === 'obj') return propStr(an, h, 'name');
  return undefined;
}

const AES_MODES: Record<string, string> = A.table({ 'AES-GCM': 'gcm', 'AES-CBC': 'cbc', 'AES-CTR': 'ctr', 'AES-KW': 'kw', 'AES-OCB': 'ocb' });

/** Algorithms with the same name for keys and operations (incl. WICG Modern Algorithms). */
function webFixedAsset(n: string): Asset | undefined {
  switch (n) {
    case 'ED25519':
      return A.ed25519Asset();
    case 'ED448':
      return A.ed448Asset();
    case 'X25519':
      return A.x25519Asset();
    case 'X448':
      return A.x448Asset();
    case 'CHACHA20-POLY1305':
      return A.streamAsset('ChaCha20-Poly1305');
    case 'KMAC128':
    case 'KMAC256':
      return A.macAsset(n, 'KMAC');
  }
  return A.pqAsset(n);
}

/** Key algorithm for generateKey / importKey / derived key types. null = not counted. */
function webKeyAsset(an: Analyzer, e: ts.Expression | undefined, bits?: number): Asset | null {
  const alg = webAlg(an, e);
  if (!alg) return A.unresolved('unknown');
  const n = alg.name;
  if (n === 'ECDSA') return A.ecdsaAsset(propStr(an, alg.obj, 'namedCurve'));
  if (n === 'ECDH') return A.ecdhAsset(propStr(an, alg.obj, 'namedCurve'));
  if (AES_MODES[n]) return A.aesAsset(bits ?? propNum(an, alg.obj, 'length'), AES_MODES[n]!);
  if (n === 'HMAC') return A.hmacAsset(webHash(an, alg));
  if (n === 'RSA-OAEP' || n === 'RSASSA-PKCS1-V1_5' || n === 'RSA-PSS') {
    const bits = propNum(an, alg.obj, 'modulusLength');
    const scheme = n === 'RSA-OAEP' ? 'oaep' : n === 'RSA-PSS' ? 'pss' : 'pkcs1';
    if (bits !== undefined) return A.rsaKeyAsset(bits, scheme);
    if (scheme === 'oaep') return A.rsaOaepAsset();
    return A.rsaSigAsset(scheme, webHash(an, alg));
  }
  // KDF base keys: the deriveKey / deriveBits call is the use (section 5).
  if (n === 'PBKDF2' || n === 'HKDF' || A.argon2Variant(n)) return null;
  return webFixedAsset(n) ?? A.opaqueAsset(n, 'unknown');
}

/** AES key size of a key argument, when the code fixes it. */
function keySize(an: Analyzer, key: ts.Expression | undefined, kinds: readonly BytesKind[]): number | undefined {
  return key ? aesBits(an, an.evaluate(key), kinds) : undefined;
}

/** Operation algorithm for sign/verify/encrypt/decrypt/wrapKey. */
function webOpAsset(an: Analyzer, e: ts.Expression | undefined, key?: ts.Expression): Asset {
  const alg = webAlg(an, e);
  if (!alg) return A.unresolved('unknown');
  const n = alg.name;
  if (n === 'ECDSA') return A.ecdsaAsset(); // curve is in the key
  if (n === 'HMAC') return A.hmacAsset(); // hash is in the key
  if (n === 'RSASSA-PKCS1-V1_5') return A.rsaSigAsset('pkcs1');
  if (n === 'RSA-PSS') return A.rsaSigAsset('pss');
  if (n === 'RSA-OAEP') return A.rsaOaepAsset();
  if (AES_MODES[n]) return A.aesAsset(keySize(an, key, ['cryptokey']), AES_MODES[n]!);
  return webFixedAsset(n) ?? A.opaqueAsset(n, 'unknown');
}

/** Derivation algorithm for deriveKey / deriveBits. */
function webDeriveAsset(an: Analyzer, e: ts.Expression | undefined): Asset {
  const alg = webAlg(an, e);
  if (!alg) return A.unresolved('unknown');
  switch (alg.name) {
    case 'PBKDF2':
      return A.pbkdf2Asset(webHash(an, alg));
    case 'HKDF':
      return A.hkdfAsset(webHash(an, alg));
    case 'ECDH':
      return A.ecdhAsset();
    case 'X25519':
      return A.x25519Asset();
    case 'X448':
      return A.x448Asset();
    default:
      return A.argon2Variant(alg.name) ?? A.opaqueAsset(alg.name, 'unknown');
  }
}

function webcrypto(an: Analyzer, path: string[], args: Args): Detection | undefined {
  if (path.length === 1 && path[0] === 'getRandomValues') return one('webcrypto.getRandomValues', A.csprngAsset());
  if (path.length !== 2 || path[0] !== 'subtle') return undefined;
  const m = path[1]!;
  const api = `webcrypto.subtle.${m}`;
  switch (m) {
    case 'digest': {
      const alg = webAlg(an, args[0]);
      return one(api, alg ? A.hashAsset(alg.name) : A.unresolved('hash'));
    }
    case 'generateKey': {
      const a = webKeyAsset(an, args[0]);
      return a ? one(api, a) : undefined;
    }
    case 'importKey': {
      const format = an.str(args[0]);
      const raw = format === 'raw' || format === 'raw-secret';
      const a = webKeyAsset(an, args[2], raw ? keySize(an, args[1], ['u8', 'buffer', 'arraybuffer']) : undefined);
      return a ? one(api, a) : undefined;
    }
    case 'sign':
    case 'verify':
      return one(api, webOpAsset(an, args[0]));
    case 'encrypt':
    case 'decrypt':
      return one(api, webOpAsset(an, args[0], args[1]));
    case 'wrapKey':
      return one(api, webOpAsset(an, args[3]));
    case 'unwrapKey': {
      const assets = [webOpAsset(an, args[3])];
      const k = webKeyAsset(an, args[4]);
      if (k) assets.push(k);
      return { api, assets };
    }
    case 'deriveKey': {
      const assets = [webDeriveAsset(an, args[0])];
      const k = webKeyAsset(an, args[2]);
      if (k) assets.push(k);
      return { api, assets };
    }
    case 'deriveBits':
      return one(api, webDeriveAsset(an, args[0]));
    case 'encapsulateBits':
    case 'decapsulateBits':
      return one(api, webOpAsset(an, args[0]));
    case 'encapsulateKey':
    case 'decapsulateKey': {
      // encapsulateKey(alg, key, sharedKeyAlg, ...), decapsulateKey(alg, key, ciphertext, sharedKeyAlg, ...)
      const assets = [webOpAsset(an, args[0])];
      const k = webKeyAsset(an, args[m === 'encapsulateKey' ? 2 : 3]);
      if (k) assets.push(k);
      return { api, assets };
    }
  }
  return undefined;
}

// ---- JOSE / jsonwebtoken -------------------------------------------------------------------------

/** Longer algorithm lists are not enumerated. */
const MAX_LISTED = 64;

/** Constant `key: ['RS256', ...]` option; 'absent' if certainly not given, undefined if unknown. */
function listOption(an: Analyzer, opts: Val | undefined, key: string): string[] | 'absent' | undefined {
  const list = prop(an, opts, key);
  if (list === 'absent' || list?.k === 'undef') return 'absent';
  const items = an.items(list);
  if (!items || items.length === 0 || items.length > MAX_LISTED) return undefined;
  const out: string[] = [];
  for (const el of items) {
    const s = an.str(el);
    if (s === undefined) return undefined;
    out.push(s);
  }
  return out;
}

/** `algorithms: [...]` option -> one asset per alg; missing option -> one UNRESOLVED. */
export function algorithmsList(an: Analyzer, optsExpr: ts.Expression | undefined): Asset[] {
  const list = listOption(an, optsExpr && an.evaluate(optsExpr), 'algorithms');
  return Array.isArray(list) ? list.map(A.jwsAlgAsset) : [A.unresolved('unknown')];
}

/** jwtDecrypt / compactDecrypt: the accepted JWE algorithms are options. */
function decryptLists(an: Analyzer, optsExpr: ts.Expression | undefined): Asset[] {
  const opts = optsExpr && an.evaluate(optsExpr);
  const out: Asset[] = [];
  for (const key of ['keyManagementAlgorithms', 'contentEncryptionAlgorithms']) {
    const list = listOption(an, opts, key);
    if (list === 'absent') continue;
    if (!list) return [A.unresolved('unknown')];
    out.push(...list.filter((x) => x !== 'dir').map(A.jwsAlgAsset));
  }
  return out.length > 0 ? out : [A.unresolved('unknown')];
}

/** Protected header of a jose builder: `alg`, and `enc` for encryption. */
function joseHeader(an: Analyzer, builder: string, arg: ts.Expression | undefined): Asset[] {
  const hdr = arg && an.evaluate(arg);
  const alg = propStr(an, hdr, 'alg');
  const out: Asset[] = [];
  // alg 'dir' is no algorithm: the content encryption key is used directly.
  if (alg === undefined) out.push(A.unresolved('unknown'));
  else if (alg !== 'dir') out.push(A.jwsAlgAsset(alg));
  if (builder.includes('Encrypt')) {
    const enc = propStr(an, hdr, 'enc');
    if (enc !== undefined) out.push(A.jwsAlgAsset(enc));
    else if (alg !== undefined) out.push(A.unresolved('unknown'));
  }
  return out;
}

/** jose generateKeyPair(alg, { crv }): the curve option of the EdDSA and ECDH-ES families. */
function joseKeyPair(an: Analyzer, args: Args): Asset {
  const alg = an.str(args[0]);
  if (alg === undefined) return A.unresolved('unknown');
  const ecdh = alg.startsWith('ECDH-ES');
  if (alg !== 'EdDSA' && !ecdh) return A.jwsAlgAsset(alg);
  const opts = args[1] ? an.evaluate(args[1]) : undefined;
  const crv = !args[1] || opts?.k === 'undef' ? 'absent' : prop(an, opts, 'crv');
  // Documented defaults: Ed25519 for EdDSA; ECDH-ES keys keep the family name.
  if (crv === 'absent' || crv?.k === 'undef') return A.jwsAlgAsset(alg);
  if (crv?.k !== 'str') return ecdh ? A.ecdhAsset() : A.unresolved('unknown');
  if (crv.v === 'Ed25519' || crv.v === 'Ed448' || crv.v === 'X25519') return A.jwsAlgAsset(crv.v);
  if (crv.v === 'X448') return A.x448Asset();
  return ecdh ? A.ecdhAsset(crv.v) : A.unresolved('unknown');
}

function jose(an: Analyzer, path: string[], args: Args): Detection | undefined {
  if (path.length === 3 && path[1] === '#new' && path[2] === 'setProtectedHeader') {
    return { api: `jose.${path[0]}.setProtectedHeader`, assets: joseHeader(an, path[0]!, args[0]) };
  }
  if (path.length !== 1) return undefined;
  const name = path[0]!;
  const api = `jose.${name}`;
  switch (name) {
    case 'jwtVerify':
    case 'compactVerify':
    case 'flattenedVerify':
    case 'generalVerify':
      return { api, assets: algorithmsList(an, args[2]) };
    case 'jwtDecrypt':
    case 'compactDecrypt':
    case 'flattenedDecrypt':
    case 'generalDecrypt':
      return { api, assets: decryptLists(an, args[2]) };
    case 'generateKeyPair':
      return one(api, joseKeyPair(an, args));
    case 'generateSecret': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('unknown') : A.jwsAlgAsset(s));
    }
  }
  return undefined;
}

/** Algorithm of jwt.sign(payload, key, options): HS256 only if certainly none is given. */
function jwtSignAsset(an: Analyzer, optsExpr: ts.Expression | undefined): Asset {
  const opts = optsExpr && an.evaluate(optsExpr);
  // sign(payload, key[, callback]): no options -> library default HS256.
  if (!optsExpr || opts?.k === 'func' || opts?.k === 'undef') return A.jwsAlgAsset('HS256');
  if (opts?.k !== 'obj') return A.unresolved('unknown');
  // options.header is merged over the generated header.
  const header = prop(an, opts, 'header');
  let alg = header === 'absent' ? 'absent' : header?.k === 'obj' ? prop(an, header, 'alg') : undefined;
  if (alg === 'absent') alg = prop(an, opts, 'algorithm');
  if (alg === 'absent') return A.jwsAlgAsset('HS256');
  return alg?.k === 'str' ? A.jwsAlgAsset(alg.v) : A.unresolved('unknown');
}

function jsonwebtoken(an: Analyzer, path: string[], args: Args): Detection | undefined {
  if (path.length !== 1) return undefined;
  const name = path[0]!;
  const api = `jsonwebtoken.${name}`;
  if (name === 'sign') return one(api, jwtSignAsset(an, args[2]));
  if (name === 'verify') return { api, assets: algorithmsList(an, args[2]) };
  return undefined;
}

// ---- node-forge, noble, bcrypt -----------------------------------------------------------------

/** Hash named by a node-forge argument: 'sha256' or a `forge.md.sha256.create()` object. */
function forgeHash(an: Analyzer, e: ts.Expression | undefined): string | 'absent' | undefined {
  if (!e) return 'absent';
  const v = an.evaluate(e);
  if (v?.k === 'null' || v?.k === 'undef' || v?.k === 'func') return 'absent';
  if (v?.k === 'str') return v.v;
  if (v?.k === 'org' && v.o.mod === 'node-forge' && v.o.path[0] === 'md' && v.o.path.at(-1) === '#md') return forgeMd(v.o.path.slice(1, -1));
  return undefined;
}

/** md.sha256 -> 'sha256', md.sha512.sha256 -> 'sha512/256'. */
function forgeMd(names: string[]): string | undefined {
  const [a, b] = names;
  if (names.length === 1 && A.canonHash(a!)) return a;
  if (names.length === 2 && a === 'sha512' && b && A.canonHash(b)) return b === 'sha384' ? b : `sha512/${b.slice(3)}`;
  return undefined;
}

/** A node-forge key: a binary string (one byte per character) or a byte buffer. */
function forgeKeyBits(an: Analyzer, key: ts.Expression | undefined): number | undefined {
  const v = key && an.evaluate(key);
  if (v?.k !== 'str') return aesBits(an, v, ['binstr', 'buffer', 'u8', 'arraybuffer']);
  // eslint-disable-next-line no-control-regex
  return /^[\x00-\xff]*$/.test(v.v) && [16, 24, 32].includes(v.v.length) ? v.v.length * 8 : undefined;
}

/** Scheme argument of the RSA key methods of node-forge. */
function forgeRsaScheme(an: Analyzer, e: ts.Expression | undefined, fallback: string): string | undefined {
  if (!e) return fallback;
  const v = an.evaluate(e);
  if (v?.k === 'undef' || v?.k === 'null') return fallback;
  if (v?.k === 'str') return v.v.toUpperCase();
  return v?.k === 'org' && v.o.path.at(-1) === '#pss' ? 'RSASSA-PSS' : undefined;
}

function forge(an: Analyzer, path: string[], args: Args): Detection | undefined {
  const name = path.join('.');
  const api = `node-forge.${name.replaceAll('#', '')}`;
  const last = path.at(-1);
  if (path[0] === 'md' && last === 'create') {
    const h = forgeMd(path.slice(1, -1));
    return h === undefined ? undefined : one(api, A.hashAsset(h));
  }
  switch (name) {
    case 'pki.rsa.generateKeyPair':
    case 'pki.rsa.createKeyPairGenerationState': {
      const v = args[0] ? an.evaluate(args[0]) : undefined;
      if (v && v.k === 'num') return one(api, A.rsaKeyAsset(v.v));
      return one(api, A.rsaKeyAsset(propNum(an, v, 'bits')));
    }
    case 'cipher.createCipher':
    case 'cipher.createDecipher': {
      const s = an.str(args[0]);
      return one(api, s === undefined ? A.unresolved('unknown') : A.forgeCipherAsset(s, forgeKeyBits(an, args[1])));
    }
    case 'hmac.#ctx.start': {
      // start(md, key); start(null, key) repeats the previous algorithm.
      const h = forgeHash(an, args[0]);
      if (h === 'absent') return undefined;
      return one('node-forge.hmac.start', h === undefined ? A.unresolved('mac') : A.hmacAsset(h));
    }
    case 'pkcs5.pbkdf2':
    case 'pbkdf2': {
      const h = forgeHash(an, args[4]); // default SHA-1
      return one(api, h === undefined ? A.unresolved('kdf') : A.pbkdf2Asset(h === 'absent' ? 'sha1' : h));
    }
    case 'random.getBytes':
    case 'random.getBytesSync':
    case 'random.generate':
      return one(api, A.csprngAsset());
    case 'ed25519.generateKeyPair':
    case 'ed25519.sign':
    case 'ed25519.verify':
      return one(api, A.ed25519Asset());
    case '#pub.encrypt':
    case '#priv.decrypt': {
      const s = forgeRsaScheme(an, args[1], 'RSAES-PKCS1-V1_5');
      const id = `node-forge.rsa.${last}`;
      if (s === 'RSA-OAEP') return one(id, A.rsaOaepAsset());
      if (s === 'RSAES-PKCS1-V1_5') return one(id, A.rsaPkcs1EncAsset());
      return one(id, s === 'RAW' || s === 'NONE' ? A.rsaKeyAsset(undefined) : A.unresolved('pke'));
    }
    case '#priv.sign':
    case '#pub.verify': {
      const s = forgeRsaScheme(an, args[last === 'sign' ? 1 : 2], 'RSASSA-PKCS1-V1_5');
      const h = last === 'sign' ? forgeHash(an, args[0]) : undefined;
      const hash = h === 'absent' ? undefined : h;
      const id = `node-forge.rsa.${last}`;
      if (s === 'RSASSA-PSS') return one(id, A.rsaSigAsset('pss', hash));
      return one(id, s === 'RSASSA-PKCS1-V1_5' ? A.rsaSigAsset('pkcs1', hash) : A.unresolved('signature'));
    }
  }
  return undefined;
}

const NOBLE_CURVES: Record<string, { sig: () => Asset; agree?: () => Asset }> = A.table({
  ed25519: { sig: A.ed25519Asset },
  ed448: { sig: A.ed448Asset },
  x25519: { sig: A.x25519Asset, agree: A.x25519Asset },
  x448: { sig: A.x448Asset, agree: A.x448Asset },
  secp256k1: { sig: () => A.ecdsaAsset('secp256k1'), agree: () => A.ecdhAsset('secp256k1') },
  p256: { sig: () => A.ecdsaAsset('P-256'), agree: () => A.ecdhAsset('P-256') },
  secp256r1: { sig: () => A.ecdsaAsset('P-256'), agree: () => A.ecdhAsset('P-256') },
  p384: { sig: () => A.ecdsaAsset('P-384'), agree: () => A.ecdhAsset('P-384') },
  secp384r1: { sig: () => A.ecdsaAsset('P-384'), agree: () => A.ecdhAsset('P-384') },
  p521: { sig: () => A.ecdsaAsset('P-521'), agree: () => A.ecdhAsset('P-521') },
  secp521r1: { sig: () => A.ecdsaAsset('P-521'), agree: () => A.ecdhAsset('P-521') },
  ed25519ph: { sig: A.ed25519Asset },
  ed25519ctx: { sig: A.ed25519Asset },
  ed448ph: { sig: A.ed448Asset },
  schnorr: { sig: A.schnorrAsset },
  bls12_381: { sig: A.blsAsset },
  brainpoolP256r1: { sig: () => A.ecdsaAsset('brainpoolP256r1'), agree: () => A.ecdhAsset('brainpoolP256r1') },
  brainpoolP384r1: { sig: () => A.ecdsaAsset('brainpoolP384r1'), agree: () => A.ecdhAsset('brainpoolP384r1') },
  brainpoolP512r1: { sig: () => A.ecdsaAsset('brainpoolP512r1'), agree: () => A.ecdhAsset('brainpoolP512r1') },
});

function nobleCurves(path: string[]): Detection | undefined {
  if (path.length !== 2) return undefined;
  const c = NOBLE_CURVES[path[0]!];
  const m = path[1]!;
  if (!c) return undefined;
  const api = `@noble/curves.${path[0]}.${m}`;
  if (m === 'getSharedSecret') return c.agree ? one(api, c.agree()) : undefined;
  if (m === 'scalarMult' && /^x(?:25519|448)$/.test(path[0]!)) return one(api, c.sig());
  if (m === 'sign' || m === 'verify' || m === 'keygen') return one(api, c.sig());
  return undefined;
}

const NOBLE_HASH_FNS: Record<string, string> = A.table({
  sha1: 'sha1',
  md5: 'md5',
  ripemd160: 'ripemd160',
  sha224: 'sha224',
  sha256: 'sha256',
  sha384: 'sha384',
  sha512: 'sha512',
  sha512_224: 'sha512/224',
  sha512_256: 'sha512/256',
  sha3_224: 'sha3-224',
  sha3_256: 'sha3-256',
  sha3_384: 'sha3-384',
  sha3_512: 'sha3-512',
  shake128: 'shake128',
  shake256: 'shake256',
  blake3: 'blake3',
  keccak_224: 'keccak224',
  keccak_256: 'keccak256',
  keccak_384: 'keccak384',
  keccak_512: 'keccak512',
});

/** Hash function passed as an argument (`hmac(sha256, ...)`), if it is a noble hash. */
function nobleHashArg(an: Analyzer, e: ts.Expression | undefined): string | undefined {
  if (!e) return undefined;
  const o = an.originOf(e);
  if (!o || o.mod !== '@noble/hashes' || o.path.length !== 1) return undefined;
  const fn = o.path[0]!;
  return fn === 'blake2b' ? 'blake2b512' : fn === 'blake2s' ? 'blake2s256' : NOBLE_HASH_FNS[fn];
}

function nobleHashes(an: Analyzer, path: string[], args: Args): Detection | undefined {
  const fn = path[0]!;
  const api = `@noble/hashes.${fn}`;
  if ((path.length === 1 || (path.length === 2 && path[1] === 'create')) && NOBLE_HASH_FNS[fn]) {
    return one(api, A.hashAsset(NOBLE_HASH_FNS[fn]!));
  }
  if (path.length !== 1 && !(path.length === 2 && path[1] === 'create' && fn === 'hmac')) return undefined;
  switch (fn) {
    case 'blake2s':
    case 'blake2b': {
      // Full length (64 / 32 bytes) unless { dkLen } says otherwise.
      const optsExpr = args[path.length === 2 ? 0 : 1];
      const opts = optsExpr && an.evaluate(optsExpr);
      const len = !optsExpr || opts?.k === 'undef' ? 'absent' : prop(an, opts, 'dkLen');
      const bytes = len === 'absent' ? (fn === 'blake2b' ? 64 : 32) : len?.k === 'num' ? len.v : undefined;
      const sized = bytes === undefined ? undefined : A.canonHash(`${fn}${bytes * 8}`);
      return one(api, A.hashAsset(sized ? sized.name : fn));
    }
    case 'randomBytes':
      return one(api, A.csprngAsset());
    case 'hmac': {
      const h = nobleHashArg(an, args[0]);
      return one(api, h === undefined ? A.unresolved('mac') : A.hmacAsset(h));
    }
    case 'pbkdf2':
    case 'pbkdf2Async': {
      const h = nobleHashArg(an, args[0]);
      return one(api, h === undefined ? A.unresolved('kdf') : A.pbkdf2Asset(h));
    }
    case 'extract':
    case 'expand':
    case 'hkdf': {
      const h = nobleHashArg(an, args[0]);
      return one(api, h === undefined ? A.unresolved('kdf') : A.hkdfAsset(h));
    }
    case 'scrypt':
    case 'scryptAsync':
      return one(api, A.scryptAsset());
    case 'argon2id':
    case 'argon2i':
    case 'argon2d':
    case 'argon2idAsync':
    case 'argon2iAsync':
    case 'argon2dAsync':
      return one(api, A.argon2Asset(fn.replace('argon2', 'Argon2').replace('Async', '')));
  }
  return undefined;
}

const BCRYPT_FNS = new Set(['hash', 'hashSync', 'compare', 'compareSync', 'verify', 'verifySync']);

function bcrypt(mod: string, path: string[]): Detection | undefined {
  if (path.length !== 1 || !BCRYPT_FNS.has(path[0]!)) return undefined;
  return one(`${mod}.${path[0]}`, A.bcryptAsset());
}

// ---- dispatch ------------------------------------------------------------------------------------

/**
 * Assets used by one call. `isNew` marks `new X(...)`; the argument list comes from
 * Analyzer.argumentsOf(), so positions after an unknown spread are never misread.
 */
export function detect(an: Analyzer, origin: Origin, args: Args, isNew: boolean): Detection | undefined {
  const { mod } = origin;
  let path = origin.path;
  if (!isNew && path.length > 1 && (path.at(-1) === 'call' || path.at(-1) === 'apply')) {
    // fn.call(thisArg, ...args); fn.apply(thisArg, array)
    const spread = path.at(-1) === 'apply' ? an.items(args[1] && an.evaluate(args[1])) : undefined;
    if (path.at(-1) === 'call') args = args.slice(1);
    else if (spread && spread.length <= 16 && spread.every((x) => x !== undefined)) args = spread as Args;
    else args = new Array<ts.Expression>(16).fill(args[1] ?? args[0]!).filter(Boolean);
    path = path.slice(0, -1);
  }
  if (isNew) return detectLibrary(an, { mod, path }, args, true);
  if (mod === 'node:tls' || mod === 'node:https' || mod === 'node:http2') return detectTls(an, { mod, path }, args);
  if (NODE_CRYPTO_COMPATIBLE.has(mod)) return path.length === 1 ? nodeCrypto(an, mod, path[0]!, args) : undefined;
  switch (mod) {
    case 'webcrypto':
      return webcrypto(an, path, args);
    case 'jose':
      return jose(an, path, args);
    case 'jsonwebtoken':
      return jsonwebtoken(an, path, args);
    case 'node-forge':
      return forge(an, path, args);
    case '@noble/curves':
      return nobleCurves(path);
    case '@noble/hashes':
      return path.length >= 1 ? nobleHashes(an, path, args) : undefined;
    case 'bcrypt':
    case 'bcryptjs':
    case 'bcrypt-nodejs':
    case '@node-rs/bcrypt':
      return bcrypt(mod, path);
  }
  return detectLibrary(an, { mod, path }, args, false);
}
