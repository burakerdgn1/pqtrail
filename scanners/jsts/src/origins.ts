// Tracked crypto libraries: module specifier -> origin, and how an origin changes
// through property access, calls and `new`. An origin names an exported API
// ("node:crypto", ["createHash"]); path segments starting with '#' stand for values
// returned by the library (they can never come from scanned property names).

import { table } from './algorithms.js';

/** Where a callee value comes from: a tracked module (or global) plus a property path. */
export interface Origin {
  mod: string;
  path: string[];
}

/** Specifiers that are their own module id. */
const PACKAGES = new Set([
  'jose',
  'jsonwebtoken',
  'node-forge',
  'bcrypt',
  'bcryptjs',
  'bcrypt-nodejs',
  '@node-rs/bcrypt',
  '@node-rs/argon2',
  'argon2',
  'crypto-js',
  'tweetnacl',
  'libsodium-wrappers',
  'libsodium-wrappers-sumo',
  'sodium-native',
  'elliptic',
  'secp256k1',
  '@noble/secp256k1',
  '@noble/ed25519',
  'node-rsa',
  'hash.js',
  'sha.js',
  'create-hash',
  'create-hmac',
  'md5',
  'sha1',
  'sha256',
  'js-md5',
  'js-sha1',
  'js-sha256',
  'js-sha512',
  'js-sha3',
  'blueimp-md5',
  'fast-sha256',
  'crypto-hash',
  'hasha',
  'hash-wasm',
  'pbkdf2',
  'scrypt-js',
  'randombytes',
  'aes-js',
  'jssha',
  'jsrsasign',
  'express-jwt',
  'koa-jwt',
  'passport-jwt',
  'fast-jwt',
  'jwt-simple',
  'hono/jwt',
  'expo-crypto',
  '@peculiar/webcrypto',
  // Not crypto libraries: needed to follow promisify() and createRequire().
  'pify',
  'es6-promisify',
  'bluebird',
]);

/** Same API as node:crypto under another name; the module id is kept for `pqtrail:api`. */
export const NODE_CRYPTO_COMPATIBLE = new Set(['node:crypto', 'crypto-browserify', 'react-native-quick-crypto', 'react-native-crypto']);

/** Any subpath of these packages exports (a part of) the package's API. */
const PREFIXES = ['@noble/curves', '@noble/hashes', '@noble/ciphers', '@noble/post-quantum', 'ethereum-cryptography', 'jose', 'hash-wasm'];

/** crypto-js/<file> exports one member of the CryptoJS object. */
const CRYPTO_JS_FILES: Record<string, string[]> = table({
  core: [],
  index: [],
  'crypto-js': [],
  md5: ['MD5'],
  sha1: ['SHA1'],
  sha224: ['SHA224'],
  sha256: ['SHA256'],
  sha384: ['SHA384'],
  sha512: ['SHA512'],
  sha3: ['SHA3'],
  ripemd160: ['RIPEMD160'],
  'hmac-md5': ['HmacMD5'],
  'hmac-sha1': ['HmacSHA1'],
  'hmac-sha224': ['HmacSHA224'],
  'hmac-sha256': ['HmacSHA256'],
  'hmac-sha384': ['HmacSHA384'],
  'hmac-sha512': ['HmacSHA512'],
  'hmac-sha3': ['HmacSHA3'],
  'hmac-ripemd160': ['HmacRIPEMD160'],
  pbkdf2: ['PBKDF2'],
  evpkdf: ['EvpKDF'],
  aes: ['AES'],
  tripledes: ['TripleDES'],
  rc4: ['RC4'],
  rabbit: ['Rabbit'],
  blowfish: ['Blowfish'],
  'mode-cfb': ['mode', 'CFB'],
  'mode-ctr': ['mode', 'CTR'],
  'mode-ctr-gladman': ['mode', 'CTRGladman'],
  'mode-ofb': ['mode', 'OFB'],
  'mode-ecb': ['mode', 'ECB'],
});

/** Origin of a module specifier, or undefined if the module is not tracked. */
export function moduleOrigin(spec: string): Origin | undefined {
  switch (spec) {
    case 'crypto':
    case 'node:crypto':
      return { mod: 'node:crypto', path: [] };
    case 'util':
    case 'node:util':
      return { mod: 'node:util', path: [] };
    case 'module':
    case 'node:module':
      return { mod: 'node:module', path: [] };
    case 'constants':
    case 'node:constants':
      return { mod: 'node:crypto', path: ['constants'] };
    case 'tls':
    case 'node:tls':
      return { mod: 'node:tls', path: [] };
    case 'https':
    case 'node:https':
      return { mod: 'node:https', path: [] };
    case 'http2':
    case 'node:http2':
      return { mod: 'node:http2', path: [] };
    case 'isomorphic-webcrypto':
    case 'uncrypto':
      return { mod: spec, path: [] };
  }
  if (PACKAGES.has(spec) || NODE_CRYPTO_COMPATIBLE.has(spec)) return { mod: spec, path: [] };
  for (const p of PREFIXES) if (spec === p || spec.startsWith(`${p}/`)) return { mod: p, path: [] };
  if (spec.startsWith('crypto-js/')) {
    const path = CRYPTO_JS_FILES[spec.slice('crypto-js/'.length).replace(/\.js$/, '')];
    return path && { mod: 'crypto-js', path: [...path] };
  }
  return undefined;
}

export const GLOBAL_OBJECTS = new Set(['globalThis', 'window', 'self', 'global']);

/** Origin of `<o>.<prop>`. */
export function extend(o: Origin, prop: string): Origin | undefined {
  if (o.path.length >= 8 || prop.startsWith('#')) return undefined;
  if (prop === 'default') return o; // ES module interop
  if (o.mod === 'globalThis' && o.path.length === 0) {
    if (prop === 'crypto') return { mod: 'webcrypto', path: [] };
    if (GLOBAL_OBJECTS.has(prop)) return o;
  }
  if (NODE_CRYPTO_COMPATIBLE.has(o.mod) && o.path.length === 0) {
    if (prop === 'webcrypto') return { mod: 'webcrypto', path: [] };
    if (prop === 'subtle') return { mod: 'webcrypto', path: ['subtle'] };
  }
  if (o.mod === '@peculiar/webcrypto' && prop === 'crypto' && o.path.length === 0) return { mod: 'webcrypto', path: [] };
  // uncrypto / isomorphic-webcrypto: default export is the WebCrypto object; `crypto` is the named export.
  if ((o.mod === 'uncrypto' || o.mod === 'isomorphic-webcrypto') && o.path.length === 0) {
    if (prop === 'crypto') return { mod: 'webcrypto', path: [] };
    if (prop === 'subtle') return { mod: 'webcrypto', path: ['subtle'] };
    if (prop === 'getRandomValues') return { mod: 'webcrypto', path: ['getRandomValues'] };
  }
  if (o.mod === 'webcrypto' && prop === 'webkitSubtle' && o.path.length === 0) return { mod: 'webcrypto', path: ['subtle'] };
  // node-forge exposes two names for some namespaces.
  if (o.mod === 'node-forge') {
    const key = [...o.path, prop].join('.');
    if (key === 'pki.ed25519') return { mod: o.mod, path: ['ed25519'] };
    if (key === 'rsa') return { mod: o.mod, path: ['pki', 'rsa'] };
    if (key === 'md.algorithms') return { mod: o.mod, path: ['md'] };
    if (key === '#pair.publicKey' || key === '#cert.publicKey') return { mod: o.mod, path: ['#pub'] };
    if (key === '#pair.privateKey') return { mod: o.mod, path: ['#priv'] };
  }
  return { mod: o.mod, path: [...o.path, prop] };
}

export function sameOrigin(a: Origin, b: Origin): boolean {
  return a.mod === b.mod && a.path.length === b.path.length && a.path.every((s, i) => s === b.path[i]);
}

const JOSE_BUILDERS = new Set(['SignJWT', 'CompactSign', 'FlattenedSign', 'GeneralSign', 'EncryptJWT', 'CompactEncrypt', 'FlattenedEncrypt']);
const JOSE_CHAIN_METHODS = new Set([
  'setProtectedHeader',
  'setUnprotectedHeader',
  'setIssuedAt',
  'setExpirationTime',
  'setNotBefore',
  'setIssuer',
  'setSubject',
  'setAudience',
  'setJti',
  'setKeyManagementParameters',
  'setContentEncryptionKey',
  'setInitializationVector',
  'setAdditionalAuthenticatedData',
  'replicateIssuerAsHeader',
  'replicateSubjectAsHeader',
  'replicateAudienceAsHeader',
  'addSignature',
]);

const FORGE_RESULTS: Record<string, string[]> = table({
  'hmac.create': ['hmac', '#ctx'],
  'pss.create': ['pss', '#pss'],
  'pki.rsa.generateKeyPair': ['#pair'],
  'pki.publicKeyFromPem': ['#pub'],
  'pki.publicKeyFromAsn1': ['#pub'],
  'pki.setRsaPublicKey': ['#pub'],
  'pki.rsa.setPublicKey': ['#pub'],
  'pki.privateKeyFromPem': ['#priv'],
  'pki.privateKeyFromAsn1': ['#priv'],
  'pki.decryptRsaPrivateKey': ['#priv'],
  'pki.setRsaPrivateKey': ['#priv'],
  'pki.certificateFromPem': ['#cert'],
});

/** Origin of the value returned by calling `o`, when the library API defines one. */
export function callResult(o: Origin): Origin | undefined {
  const last = o.path.at(-1);
  if (o.mod === 'jose' && o.path.length === 3 && o.path[1] === '#new' && JOSE_CHAIN_METHODS.has(last!)) {
    return { mod: 'jose', path: o.path.slice(0, 2) }; // builder methods return `this`
  }
  if (o.mod === 'node-forge') {
    if (o.path[0] === 'md' && last === 'create') return { mod: o.mod, path: [...o.path.slice(0, -1), '#md'] };
    const path = FORGE_RESULTS[o.path.join('.')];
    return path && { mod: o.mod, path: [...path] };
  }
  if (o.mod === 'node:module' && last === 'createRequire') return { mod: o.mod, path: ['#require'] };
  if (o.mod === 'hash-wasm' && o.path.length === 1 && last!.startsWith('create')) return { mod: o.mod, path: [last!, '#hasher'] };
  return undefined;
}

/** Origin of `new <o>(...)`. */
export function newResult(o: Origin): Origin | undefined {
  if (o.mod === 'jose' && o.path.length === 1 && JOSE_BUILDERS.has(o.path[0]!)) return { mod: 'jose', path: [o.path[0]!, '#new'] };
  if (o.mod === '@peculiar/webcrypto' && o.path.length === 1 && o.path[0] === 'Crypto') return { mod: 'webcrypto', path: [] };
  return undefined;
}

export function isPromisify(o: Origin): boolean {
  if (o.path.length > 1) return false;
  if (o.mod === 'pify') return o.path.length === 0;
  if (o.mod === 'node:util' || o.mod === 'bluebird' || o.mod === 'es6-promisify') return o.path[0] === 'promisify';
  return false;
}
