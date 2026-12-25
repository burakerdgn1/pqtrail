// npm crypto libraries beyond the ones in apis.ts. Same rules: the binding must come
// from the package, documented defaults count as resolved, everything else that the call
// does not state is dropped from the name (family level) or UNRESOLVED.

import ts from 'typescript';
import * as A from './algorithms.js';
import type { Asset } from './algorithms.js';
import { prop, propNum, propStr, unwrap, type Analyzer, type Origin, type Val } from './analyzer.js';
import { algorithmsList, one, type Args, type Detection } from './apis.js';
import { aesBits } from './keymaterial.js';

type Rule = (an: Analyzer, path: string[], args: Args, mod: string) => Detection | undefined;

const XSALSA = (): Asset => A.streamAsset('XSalsa20-Poly1305');

// ---- crypto-js -------------------------------------------------------------------------------

const CRYPTO_JS_HASHES: Record<string, string> = A.table({
  MD5: 'md5',
  SHA1: 'sha1',
  SHA224: 'sha224',
  SHA256: 'sha256',
  SHA384: 'sha384',
  SHA512: 'sha512',
  SHA3: 'keccak', // the library documents that this is Keccak[c=2d], not FIPS 202
  RIPEMD160: 'ripemd160',
});
const CRYPTO_JS_CIPHERS = new Set(['AES', 'TripleDES', 'DES', 'RC4', 'RC4Drop', 'Rabbit', 'RabbitLegacy', 'Blowfish']);
const CRYPTO_JS_MODES: Record<string, string> = A.table({ CBC: 'cbc', ECB: 'ecb', CFB: 'cfb', OFB: 'ofb', CTR: 'ctr', CTRGladman: 'ctr' });

/** `CryptoJS.algo.SHA256` (or a static import of it) given as an argument. */
function cryptoJsHash(v: Val | undefined): string | undefined {
  if (v?.k !== 'org' || v.o.mod !== 'crypto-js') return undefined;
  return CRYPTO_JS_HASHES[v.o.path.at(-1)!];
}

/**
 * AES key size of CryptoJS.AES.encrypt / decrypt: a WordArray keeps its length, a string
 * is a passphrase from which the library derives a 256-bit key.
 */
function cryptoJsKeyBits(an: Analyzer, key: ts.Expression | undefined, optsExpr: ts.Expression | undefined): number | undefined {
  if (!key) return undefined;
  const v = an.evaluate(key);
  if (v?.k === 'bytes') return aesBits(an, v, ['wordarray', 'buffer', 'u8', 'arraybuffer']);
  const x = unwrap(key);
  const text =
    v?.k === 'str' ||
    (!v && (ts.isTemplateExpression(x) || (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken && [x.left, x.right].some((s) => an.str(s) !== undefined))));
  if (!text) return undefined;
  // A `kdf` option replaces the derivation.
  const opts = optsExpr && an.evaluate(optsExpr);
  return !optsExpr || opts?.k === 'undef' || prop(an, opts, 'kdf') === 'absent' ? 256 : undefined;
}

function cryptoJsCipher(an: Analyzer, name: string, optsExpr: ts.Expression | undefined, key?: ts.Expression): Asset {
  if (name === 'RC4' || name === 'RC4Drop') return A.nodeCipherAsset('rc4');
  if (name.startsWith('Rabbit')) return { name: 'Rabbit', props: { primitive: 'stream-cipher', algorithmFamily: 'RABBIT' }, resolution: 'resolved' };
  const opts = optsExpr && an.evaluate(optsExpr);
  const given = !optsExpr || opts?.k === 'undef' ? 'absent' : prop(an, opts, 'mode');
  let mode: string | undefined = 'cbc'; // documented default
  if (given !== 'absent') mode = given?.k === 'org' && given.o.mod === 'crypto-js' && given.o.path[0] === 'mode' ? CRYPTO_JS_MODES[given.o.path[1] ?? ''] : undefined;
  if (mode === undefined) return A.unresolved('block-cipher');
  if (name === 'AES') return A.aesAsset(cryptoJsKeyBits(an, key, optsExpr), mode);
  return A.nodeCipherAsset(`${name === 'TripleDES' ? 'des-ede3' : name === 'DES' ? 'des' : 'bf'}-${mode}`);
}

const cryptoJs: Rule = (an, path, args) => {
  const api = `crypto-js.${path.join('.')}`;
  const [a, b, c] = path;
  if (path.length === 1) {
    if (a === 'SHA3') {
      const opts = args[1] && an.evaluate(args[1]);
      const bits = !args[1] || opts?.k === 'undef' ? 512 : prop(an, opts, 'outputLength') === 'absent' ? 512 : propNum(an, opts, 'outputLength');
      return one(api, A.hashAsset(bits === undefined ? 'keccak' : `keccak${bits}`));
    }
    if (CRYPTO_JS_HASHES[a!]) return one(api, A.hashAsset(CRYPTO_JS_HASHES[a!]!));
    const h = a!.startsWith('Hmac') ? CRYPTO_JS_HASHES[a!.slice(4)] : undefined;
    if (h) return one(api, A.hmacAsset(h === 'keccak' ? 'keccak512' : h));
    if (a === 'PBKDF2') {
      // The default hasher changed between releases (SHA-1, then SHA-256): not stated.
      const opts = args[2] && an.evaluate(args[2]);
      const hasher = !args[2] || opts?.k === 'undef' ? 'absent' : prop(an, opts, 'hasher');
      if (hasher === 'absent') return one(api, A.pbkdf2Asset());
      const name = cryptoJsHash(hasher);
      return one(api, name ? A.pbkdf2Asset(name) : A.unresolved('kdf'));
    }
    if (a === 'EvpKDF') return one(api, A.evpKdfAsset());
    return undefined;
  }
  if (path.length === 2 && (b === 'encrypt' || b === 'decrypt') && CRYPTO_JS_CIPHERS.has(a!)) return one(api, cryptoJsCipher(an, a!, args[2], args[1]));
  if (api === 'crypto-js.lib.WordArray.random') return one(api, A.csprngAsset());
  if (path.length === 3 && a === 'algo') {
    if (CRYPTO_JS_CIPHERS.has(b!) && (c === 'createEncryptor' || c === 'createDecryptor')) return one(api, cryptoJsCipher(an, b!, args[1]));
    if (c !== 'create') return undefined;
    if (b === 'SHA3') return one(api, A.hashAsset('keccak'));
    if (CRYPTO_JS_HASHES[b!]) return one(api, A.hashAsset(CRYPTO_JS_HASHES[b!]!));
    if (b === 'HMAC') {
      const h = cryptoJsHash(args[0] && an.evaluate(args[0]));
      return one(api, h ? A.hmacAsset(h) : A.unresolved('mac'));
    }
  }
  return undefined;
};

// ---- NaCl / libsodium ----------------------------------------------------------------------------

const tweetnacl: Rule = (_an, path) => {
  const name = path.join('.');
  const api = `tweetnacl.${name}`;
  switch (name) {
    case 'box':
    case 'box.open':
      return { api, assets: [A.x25519Asset(), XSALSA()] };
    case 'box.after':
    case 'box.open.after':
    case 'secretbox':
    case 'secretbox.open':
      return one(api, XSALSA());
    case 'box.before':
    case 'box.keyPair':
    case 'scalarMult':
    case 'scalarMult.base':
      return one(api, A.x25519Asset());
    case 'auth':
      return one(api, A.macAsset('HMAC-SHA-512-256', 'HMAC'));
    case 'sign':
    case 'sign.open':
    case 'sign.detached':
    case 'sign.detached.verify':
    case 'sign.keyPair':
    case 'sign.keyPair.fromSeed':
      return one(api, A.ed25519Asset());
    case 'hash':
      return one(api, A.hashAsset('sha512'));
    case 'randomBytes':
      return one(api, A.csprngAsset());
  }
  return undefined;
};

/** libsodium function prefixes, longest first. `ops` are the suffixes that use the algorithm. */
const SODIUM: [RegExp, () => Asset[]][] = [
  [/^crypto_secretstream_xchacha20poly1305_(?:keygen|init_push|init_pull)$/, () => [A.streamAsset('XChaCha20-Poly1305')]],
  [/^crypto_aead_xchacha20poly1305_ietf_(?:encrypt|decrypt|keygen)$/, () => [A.streamAsset('XChaCha20-Poly1305')]],
  [/^crypto_aead_chacha20poly1305_(?:ietf_)?(?:encrypt|decrypt|keygen)$/, () => [A.streamAsset('ChaCha20-Poly1305')]],
  [/^crypto_aead_aes256gcm_(?:encrypt|decrypt|keygen)$/, () => [A.aesAsset(256, 'gcm')]],
  [/^crypto_secretbox(?:_(?:easy|open_easy|open|detached|open_detached|keygen))?$/, () => [XSALSA()]],
  [/^crypto_box(?:_(?:easy|open_easy|open|detached|open_detached|seal|seal_open))?$/, () => [A.x25519Asset(), XSALSA()]],
  [/^crypto_box_(?:easy|open_easy)_afternm$/, () => [XSALSA()]],
  [/^crypto_box_(?:keypair|seed_keypair|beforenm)$/, () => [A.x25519Asset()]],
  [/^crypto_(?:kx_(?:keypair|seed_keypair|client_session_keys|server_session_keys)|scalarmult)$/, () => [A.x25519Asset()]],
  [/^crypto_sign(?:_(?:keypair|seed_keypair|detached|verify_detached|open|init|final_create|final_verify))?$/, () => [A.ed25519Asset()]],
  [/^crypto_generichash(?:_init|_batch|_keygen)?$/, () => [A.hashAsset('blake2b')]],
  [/^crypto_kdf_(?:derive_from_key|keygen)$/, () => [{ name: 'BLAKE2b', props: { primitive: 'kdf', algorithmFamily: 'BLAKE2' }, resolution: 'resolved' }]],
  [/^crypto_hash_sha256(?:_init)?$/, () => [A.hashAsset('sha256')]],
  [/^crypto_hash(?:_sha512(?:_init)?)?$/, () => [A.hashAsset('sha512')]],
  [/^crypto_auth_hmacsha256(?:_verify|_init|_keygen)?$/, () => [A.hmacAsset('sha256')]],
  [/^crypto_auth_hmacsha512(?:_verify|_init|_keygen)?$/, () => [A.hmacAsset('sha512')]],
  [/^crypto_auth(?:_hmacsha512256)?(?:_verify|_init|_keygen)?$/, () => [A.macAsset('HMAC-SHA-512-256', 'HMAC')]], // truncated to 256 bits
  [/^crypto_onetimeauth(?:_verify|_init|_keygen)?$/, () => [A.macAsset('Poly1305', 'Poly1305')]],
  [/^crypto_shorthash(?:_keygen)?$/, () => [A.macAsset('SipHash-2-4', 'SipHash')]],
  [/^crypto_stream(?:_xor|_keygen)?$/, () => [A.streamAsset('XSalsa20')]],
  [/^crypto_pwhash_scryptsalsa208sha256(?:_str|_str_verify|_ll)?$/, () => [A.scryptAsset()]],
  [/^crypto_pwhash_str(?:_verify)?$/, () => [A.argon2Asset('Argon2id')]],
  [/^randombytes_(?:buf|random|uniform|buf_deterministic)$/, () => [A.csprngAsset()]],
];

const sodium: Rule = (an, path, args, mod) => {
  const name = path.filter((s) => s !== 'ready').join('.');
  const api = `${mod}.${name}`;
  if (name === 'crypto_pwhash' || name === 'crypto_pwhash_async') {
    // libsodium-wrappers: (keyLength, password, salt, ops, mem, algorithm)
    // sodium-native: (out, password, salt, ops, mem, algorithm)
    const v = args[5] && an.evaluate(args[5]);
    const alg = v?.k === 'org' ? v.o.path.at(-1)! : v?.k === 'num' ? String(v.v) : '';
    if (/ARGON2ID13$|_ALG_DEFAULT$|^2$/.test(alg)) return one(api, A.argon2Asset('Argon2id'));
    if (/ARGON2I13$|^1$/.test(alg)) return one(api, A.argon2Asset('Argon2i'));
    return one(api, A.argon2Asset('Argon2'));
  }
  if (/^crypto_generichash(?:_batch)?$/.test(name)) {
    const first = args[0] && an.evaluate(args[0]);
    // libsodium-wrappers: first arg is the output length. sodium-native: first arg is the output buffer.
    const n = first?.k === 'num' ? first.v : first?.k === 'bytes' ? first.n : undefined;
    if (n === 32) return one(api, A.hashAsset('blake2b256'));
    if (n === 64) return one(api, A.hashAsset('blake2b512'));
    return one(api, A.hashAsset('blake2b'));
  }
  const hit = SODIUM.find(([re]) => re.test(name));
  return hit && { api, assets: hit[1]() };
};

// ---- noble ciphers, post-quantum, single-curve packages ---------------------------------------------

const NOBLE_CIPHERS: Record<string, (bits?: number) => Asset> = A.table({
  gcm: (bits) => A.aesAsset(bits, 'gcm'),
  siv: (bits) => A.aesAsset(bits, 'gcm-siv'),
  gcmsiv: (bits) => A.aesAsset(bits, 'gcm-siv'),
  aessiv: () => A.aesAsset(undefined, 'siv'),
  cbc: (bits) => A.aesAsset(bits, 'cbc'),
  ctr: (bits) => A.aesAsset(bits, 'ctr'),
  ecb: (bits) => A.aesAsset(bits, 'ecb'),
  cfb: (bits) => A.aesAsset(bits, 'cfb'),
  aeskw: (bits) => A.aesAsset(bits, 'kw'),
  aeskwp: (bits) => A.aesAsset(bits, 'kwp'),
  chacha20poly1305: () => A.streamAsset('ChaCha20-Poly1305'),
  xchacha20poly1305: () => A.streamAsset('XChaCha20-Poly1305'),
  chacha20: () => A.streamAsset('ChaCha20'),
  chacha20orig: () => A.streamAsset('ChaCha20'),
  xchacha20: () => A.streamAsset('XChaCha20'),
  chacha8: () => A.streamAsset('ChaCha8'),
  chacha12: () => A.streamAsset('ChaCha12'),
  xsalsa20poly1305: XSALSA,
  secretbox: XSALSA,
  salsa20: () => A.streamAsset('Salsa20'),
  xsalsa20: () => A.streamAsset('XSalsa20'),
  randomBytes: () => A.csprngAsset(),
});

const nobleCiphers: Rule = (an, path, args) => {
  const f = path.length === 1 ? NOBLE_CIPHERS[path[0]!] : undefined;
  if (!f) return undefined;
  const key = args[0] && an.evaluate(args[0]);
  return one(`@noble/ciphers.${path[0]}`, f(aesBits(an, key, ['u8', 'buffer', 'arraybuffer'])));
};

const PQ_METHODS = new Set(['keygen', 'sign', 'verify', 'encapsulate', 'decapsulate']);

const noblePostQuantum: Rule = (_an, path) => {
  const api = `@noble/post-quantum.${path.join('.')}`;
  if (path.length === 1 && path[0] === 'randomBytes') return one(api, A.csprngAsset());
  if (path.length !== 2 || !PQ_METHODS.has(path[1]!)) return undefined;
  const a = A.pqAsset(path[0]!);
  return a && one(api, a);
};

/** Packages that implement one curve: sign/verify and the shared secret. */
function singleCurve(sig: () => Asset, agree: () => Asset, sigNames: string[], agreeNames: string[]): Rule {
  return (_an, path, _args, mod) => {
    const name = path.join('.');
    const api = `${mod}.${name}`;
    if (sigNames.includes(name)) return one(api, sig());
    return agreeNames.includes(name) ? one(api, agree()) : undefined;
  };
}

const K1 = (): Asset => A.ecdsaAsset('secp256k1');
const K1DH = (): Asset => A.ecdhAsset('secp256k1');

const ethereumCryptography: Rule = (an, path, args) => {
  const [name, method] = path;
  const api = `ethereum-cryptography.${path.join('.')}`;
  if (name === 'secp256k1' && (method === 'sign' || method === 'verify')) return one(api, K1());
  if (name === 'secp256k1' && method === 'getSharedSecret') return one(api, K1DH());
  if (path.length !== 1) return undefined;
  if (/^(?:sha256|sha512|ripemd160|keccak(?:224|256|384|512))$/.test(name!)) return one(api, A.hashAsset(name!));
  if (name === 'getRandomBytes' || name === 'getRandomBytesSync') return one(api, A.csprngAsset());
  if (name === 'scrypt' || name === 'scryptSync') return one(api, A.scryptAsset());
  if (name === 'pbkdf2' || name === 'pbkdf2Sync') return one(api, withHash(an, args[4], 'kdf', A.pbkdf2Asset));
  return undefined;
};

// ---- hash packages ------------------------------------------------------------------------------------

function withHash(an: Analyzer, e: ts.Expression | undefined, primitive: string, build: (h: string) => Asset): Asset {
  const s = an.str(e);
  return s === undefined ? A.unresolved(primitive) : build(s);
}

/** Packages whose exports are hash functions named after the algorithm. */
const HASH_PACKAGES: Record<string, { root?: string; names: RegExp }> = A.table({
  md5: { root: 'md5', names: /^$/ },
  sha1: { root: 'sha1', names: /^$/ },
  sha256: { root: 'sha256', names: /^$/ },
  'blueimp-md5': { root: 'md5', names: /^$/ },
  'js-md5': { root: 'md5', names: /^md5$/ },
  'js-sha1': { root: 'sha1', names: /^sha1$/ },
  'js-sha256': { root: 'sha256', names: /^sha(?:224|256)$/ },
  'js-sha512': { root: 'sha512', names: /^sha(?:384|512|512_224|512_256)$/ },
  'js-sha3': { names: /^(?:sha3_|keccak_?)(?:224|256|384|512)$|^shake(?:128|256)$/ },
  'crypto-hash': { names: /^sha(?:1|256|384|512)$/ },
});
/** Output forms and instance factories of the js-* family. */
const HASH_FORMS = new Set(['hex', 'array', 'digest', 'arrayBuffer', 'buffer', 'base64', 'create', 'update']);

function canonPackageHash(name: string): string {
  const m = /^sha512_(224|256)$/.exec(name);
  return m ? `sha512/${m[1]}` : name;
}

const hashPackage: Rule = (_an, path, _args, mod) => {
  const pkg = HASH_PACKAGES[mod]!;
  const api = [mod, ...path].join('.');
  const rest = [...path];
  let name = pkg.root;
  if (rest.length > 0 && pkg.names.test(rest[0]!)) name = rest.shift()!;
  if (name === undefined) return undefined;
  const hmac = rest[0] === 'hmac';
  if (hmac) rest.shift();
  if (rest.length > 1 || (rest.length === 1 && !HASH_FORMS.has(rest[0]!))) return undefined;
  const h = canonPackageHash(name);
  return one(api, hmac ? A.hmacAsset(h) : A.hashAsset(h));
};

const hashJs: Rule = (an, path, args) => {
  const api = `hash.js.${path.join('.')}`;
  const name = path[0] === 'sha' || path[0] === 'ripemd' ? path[1] : path[0];
  if (name && path.length <= 2 && /^(?:sha(?:1|224|256|384|512)|ripemd160)$/.test(name)) return one(api, A.hashAsset(name));
  if (path.length === 1 && name === 'hmac') {
    const h = args[0] && an.originOf(args[0]);
    const inner = h && h.mod === 'hash.js' ? h.path.at(-1) : undefined;
    return one(api, inner && A.canonHash(inner) ? A.hmacAsset(inner) : A.unresolved('mac'));
  }
  return undefined;
};

/** Packages with the calling convention of one node:crypto function. */
const fastSha256: Rule = (_an, path) => {
  const name = path.join('.');
  const api = ['fast-sha256', ...path].join('.');
  if (name === '' || name === 'hash') return one(api, A.hashAsset('sha256'));
  if (name === 'hmac') return one(api, A.hmacAsset('sha256'));
  if (name === 'hkdf') return one(api, A.hkdfAsset('sha256'));
  return name === 'pbkdf2' ? one(api, A.pbkdf2Asset('sha256')) : undefined;
};

const hasha: Rule = (an, path, args) => {
  const name = path.join('.');
  if (!/^(?:|async|fromFile|fromFileSync|fromStream|hash|hashSync|hashFile|hashFileSync|hashStream)$/.test(name)) return undefined;
  const opts = args[1] && an.evaluate(args[1]);
  const alg = !args[1] || opts?.k === 'undef' ? 'absent' : prop(an, opts, 'algorithm');
  const h = alg === 'absent' ? 'sha512' : alg?.k === 'str' ? alg.v : undefined; // documented default
  return one(['hasha', ...path].join('.'), h === undefined ? A.unresolved('hash') : A.hashAsset(h));
};

const hashWasm: Rule = (an, path, args) => {
  const name = path[0];
  if (path.length !== 1 || !name) return undefined;
  const api = `hash-wasm.${name}`;
  const bare = /^create[A-Z]/.test(name) ? name.slice(6).toLowerCase() : name.toLowerCase();
  /** createSHA256() given as hasher: hash-wasm passes hashers, not names. */
  const hasher = (e: ts.Expression | undefined): string | undefined => {
    const o = e && an.originOf(e);
    return o && o.mod === 'hash-wasm' && o.path[1] === '#hasher' ? o.path[0]!.slice(6).toLowerCase() : undefined;
  };
  const opts = args[0] && an.evaluate(args[0]);
  switch (bare) {
    case 'argon2id':
    case 'argon2i':
    case 'argon2d':
      return one(api, A.argon2Variant(bare)!);
    case 'argon2verify':
      return one(api, A.argon2Asset('Argon2'));
    case 'bcrypt':
    case 'bcryptverify':
      return one(api, A.bcryptAsset());
    case 'scrypt':
      return one(api, A.scryptAsset());
    case 'hmac': {
      const h = hasher(args[0]);
      return one(api, h ? A.hmacAsset(h) : A.unresolved('mac'));
    }
    case 'pbkdf2': {
      const f = prop(an, opts, 'hashFunction');
      const o = f !== 'absent' && f?.k === 'org' && f.o.path[1] === '#hasher' ? f.o.path[0]!.slice(6).toLowerCase() : undefined;
      return one(api, o ? A.pbkdf2Asset(o) : A.unresolved('kdf'));
    }
  }
  return /^(?:md[45]|sha(?:1|224|256|384|512)|ripemd160|blake3|whirlpool|sm3)$/.test(bare) ? one(api, A.hashAsset(bare)) : undefined;
};

// ---- password hashing ------------------------------------------------------------------------------------

const argon2: Rule = (an, path, args, mod) => {
  const name = path.join('.');
  const api = `${mod}.${name}`;
  if (/^verify(?:Sync)?$/.test(name)) return one(api, A.argon2Asset('Argon2')); // the variant is in the encoded hash
  if (!/^hash(?:Sync|Raw|RawSync)?$/.test(name)) return undefined;
  const opts = args[1] && an.evaluate(args[1]);
  const v = !args[1] || opts?.k === 'undef' ? 'absent' : prop(an, opts, mod === 'argon2' ? 'type' : 'algorithm');
  if (v === 'absent' || v?.k === 'undef') return one(api, A.argon2Asset('Argon2id')); // documented default
  if (v?.k === 'org' && v.o.mod === mod) return one(api, A.argon2Variant(v.o.path.at(-1)!) ?? A.unresolved('kdf'));
  // argon2d = 0, argon2i = 1, argon2id = 2 in both packages.
  const byNumber = v?.k === 'num' ? ['Argon2d', 'Argon2i', 'Argon2id'][v.v] : undefined;
  return one(api, byNumber ? A.argon2Asset(byNumber) : A.unresolved('kdf'));
};

// ---- key objects created with `new` ------------------------------------------------------------------------

const elliptic: Rule = (an, path, args) => {
  const api = `elliptic.${path.join('.')}`;
  if (path.length !== 1) return undefined;
  const s = an.str(args[0]);
  if (path[0] === 'ec') {
    if (s === undefined) return one(api, A.unresolved('unknown'));
    if (s === 'curve25519') return one(api, A.x25519Asset());
    return one(api, s === 'ed25519' ? A.ed25519Asset() : A.ecdsaAsset(s));
  }
  if (path[0] === 'eddsa') return one(api, s === 'ed25519' ? A.ed25519Asset() : A.unresolved('signature'));
  return undefined;
};

const nodeRsa: Rule = (an, path, args) => {
  // new NodeRSA({ b: 2048 }) generates a key; new NodeRSA(pem) only loads one.
  if (path.length !== 0 || !args[0]) return undefined;
  const v = an.evaluate(args[0]);
  const b = v?.k === 'obj' ? prop(an, v, 'b') : 'absent';
  return b === 'absent' ? undefined : one('node-rsa', A.rsaKeyAsset(b?.k === 'num' ? b.v : undefined));
};

const AES_JS: Record<string, string> = A.table({ ecb: 'ecb', cbc: 'cbc', cfb: 'cfb', ofb: 'ofb', ctr: 'ctr', ECB: 'ecb', CBC: 'cbc', CFB: 'cfb', OFB: 'ofb', CTR: 'ctr' });

const aesJs: Rule = (_an, path) => {
  const mode = path.length === 1 || (path.length === 2 && path[0] === 'ModeOfOperation') ? AES_JS[path.at(-1)!] : undefined;
  return mode === undefined ? undefined : one(`aes-js.${path.join('.')}`, A.aesAsset(undefined, mode));
};

const jssha: Rule = (an, path, args) => {
  if (path.length > 1) return undefined;
  const s = an.str(args[0]);
  if (s === undefined) return one('jssha', A.unresolved('hash'));
  const opts = args[2] && an.evaluate(args[2]);
  const key = args[2] ? prop(an, opts, 'hmacKey') : 'absent';
  if (key === undefined && opts?.k !== 'obj') return one('jssha', A.unresolved('unknown'));
  return one('jssha', key === 'absent' ? A.hashAsset(s) : A.hmacAsset(s));
};

/** jsrsasign signature names: 'SHA256withRSA', 'SHA384withECDSA', 'SHA256withRSAandMGF1'. */
function jsrsasignAlg(raw: string): Asset {
  const m = /^(md5|ripemd160|sha\d+)with(rsaandmgf1|rsa|ecdsa|dsa)$/i.exec(raw);
  if (!m) return A.opaqueAsset(raw, 'unknown');
  const kind = m[2]!.toLowerCase();
  if (kind === 'ecdsa') return A.ecdsaAsset();
  if (kind === 'dsa') return A.dsaAsset(undefined);
  return A.rsaSigAsset(kind === 'rsa' ? 'pkcs1' : 'pss', m[1]!);
}

const jsrsasignNew: Rule = (an, path, args) => {
  const name = path.join('.');
  const kind = /^(?:KJUR\.crypto\.)?(Signature|MessageDigest|Mac)$/.exec(name)?.[1];
  if (!kind) return undefined;
  const alg = propStr(an, args[0] && an.evaluate(args[0]), 'alg');
  const api = `jsrsasign.${name}`;
  if (kind === 'Signature') return one(api, alg === undefined ? A.unresolved('signature') : jsrsasignAlg(alg));
  if (kind === 'MessageDigest') return one(api, alg === undefined ? A.unresolved('hash') : A.hashAsset(alg));
  return one(api, alg === undefined ? A.unresolved('mac') : A.hmacAsset(alg.replace(/^hmac/i, '')));
};

const jsrsasign: Rule = (an, path, args) => {
  const name = path.join('.');
  const api = `jsrsasign.${name}`;
  const util = /^KJUR\.crypto\.Util\.(md5|sha1|sha256|sha512|ripemd160)$/.exec(name);
  if (util) return one(api, A.hashAsset(util[1]!));
  if (name === 'KEYUTIL.generateKeypair') {
    const type = an.str(args[0]);
    if (type === 'RSA') return one(api, A.rsaKeyAsset(an.num(args[1])));
    return one(api, type === 'EC' ? A.ecdsaAsset(an.str(args[1])) : A.unresolved('unknown'));
  }
  if (/^(?:KJUR\.jws\.)?JWS\.sign$/.test(name)) {
    const alg = an.str(args[0]) ?? propStr(an, args[1] && an.evaluate(args[1]), 'alg');
    return one(api, alg === undefined ? A.unresolved('unknown') : A.jwsAlgAsset(alg));
  }
  return undefined;
};

// ---- JWT helpers ---------------------------------------------------------------------------------------------

const jwtMiddleware: Rule = (an, path, args, mod) => {
  if (path.length > 1 || (path.length === 1 && path[0] !== 'expressjwt')) return undefined;
  return { api: [mod, ...path].join('.'), assets: algorithmsList(an, args[0]) };
};

const fastJwt: Rule = (an, path, args) => {
  const name = path.join('.');
  const api = `fast-jwt.${name}`;
  if (name === 'createVerifier') return { api, assets: algorithmsList(an, args[0]) };
  if (name !== 'createSigner') return undefined;
  // Without `algorithm` the library picks one from the key.
  const alg = propStr(an, args[0] && an.evaluate(args[0]), 'algorithm');
  return one(api, alg === undefined ? A.unresolved('unknown') : A.jwsAlgAsset(alg));
};

/** encode(payload, key, alg = 'HS256') and friends: the algorithm is a positional argument. */
function positionalJwt(names: Record<string, { at: number; fallback?: string }>): Rule {
  const byName = A.table(names);
  return (an, path, args, mod) => {
    const r = path.length === 1 ? byName[path[0]!] : undefined;
    if (!r) return undefined;
    const e = args[r.at];
    const s = !e || an.evaluate(e)?.k === 'undef' ? r.fallback : an.str(e);
    return one(`${mod}.${path[0]}`, s === undefined ? A.unresolved('unknown') : A.jwsAlgAsset(s));
  };
}

// ---- Expo ------------------------------------------------------------------------------------------------------

const expoCrypto: Rule = (an, path, args) => {
  const name = path.join('.');
  const api = `expo-crypto.${name}`;
  if (name === 'digestStringAsync' || name === 'digest') {
    // CryptoDigestAlgorithm.SHA256 (its value is 'SHA-256')
    const v = args[0] && an.evaluate(args[0]);
    const s = v?.k === 'str' ? v.v : v?.k === 'org' && v.o.path[0] === 'CryptoDigestAlgorithm' ? v.o.path[1] : undefined;
    return one(api, s === undefined ? A.unresolved('hash') : A.hashAsset(s));
  }
  return /^(?:getRandomBytes|getRandomBytesAsync|getRandomValues)$/.test(name) ? one(api, A.csprngAsset()) : undefined;
};

// ---- dispatch -----------------------------------------------------------------------------------------------------

const root = (f: (an: Analyzer, args: Args) => Asset, names: readonly string[] = []): Rule => {
  return (an, path, args, mod) => (path.length === 0 || (path.length === 1 && names.includes(path[0]!)) ? one([mod, ...path].join('.'), f(an, args)) : undefined);
};

const CALLS: Record<string, Rule> = A.table<Rule>({
  'crypto-js': cryptoJs,
  tweetnacl,
  'libsodium-wrappers': sodium,
  'libsodium-wrappers-sumo': sodium,
  'sodium-native': sodium,
  '@noble/ciphers': nobleCiphers,
  '@noble/post-quantum': noblePostQuantum,
  '@noble/secp256k1': singleCurve(K1, K1DH, ['sign', 'signAsync', 'signSync', 'verify', 'verifyAsync', 'keygen', 'keygenAsync'], ['getSharedSecret']),
  '@noble/ed25519': singleCurve(A.ed25519Asset, A.x25519Asset, ['sign', 'signAsync', 'verify', 'verifyAsync', 'keygen', 'keygenAsync', 'sync.sign', 'sync.verify'], ['getSharedSecret']),
  secp256k1: singleCurve(K1, K1DH, ['ecdsaSign', 'ecdsaVerify', 'sign', 'verify'], ['ecdh']),
  'ethereum-cryptography': ethereumCryptography,
  'hash.js': hashJs,
  'fast-sha256': fastSha256,
  hasha,
  'hash-wasm': hashWasm,
  argon2,
  '@node-rs/argon2': argon2,
  'sha.js': root((an, args) => withHash(an, args[0], 'hash', A.hashAsset)),
  'create-hash': root((an, args) => withHash(an, args[0], 'hash', A.hashAsset)),
  'create-hmac': root((an, args) => withHash(an, args[0], 'mac', A.hmacAsset)),
  // The digest is optional in this package (SHA-1) and may be replaced by the callback.
  pbkdf2: (an, path, args) =>
    path.length === 1 && /^pbkdf2(?:Sync)?$/.test(path[0]!) ? one(`pbkdf2.${path[0]}`, withHash(an, args[4], 'kdf', A.pbkdf2Asset)) : undefined,
  'scrypt-js': root(A.scryptAsset, ['scrypt', 'syncScrypt']),
  randombytes: root(A.csprngAsset),
  jsrsasign,
  'express-jwt': jwtMiddleware,
  'koa-jwt': jwtMiddleware,
  'fast-jwt': fastJwt,
  'jwt-simple': positionalJwt({ encode: { at: 2, fallback: 'HS256' }, decode: { at: 3 } }),
  'hono/jwt': positionalJwt({ sign: { at: 2, fallback: 'HS256' }, verify: { at: 2 } }),
  'expo-crypto': expoCrypto,
});

const CONSTRUCTORS: Record<string, Rule> = A.table<Rule>({
  elliptic,
  'node-rsa': nodeRsa,
  'aes-js': aesJs,
  jssha,
  jsrsasign: jsrsasignNew,
  'sha.js': (_an, path) => (path.length === 1 && A.canonHash(path[0]!) ? one(`sha.js.${path[0]}`, A.hashAsset(path[0]!)) : undefined),
  'passport-jwt': (an, path, args) => (path.length === 1 && path[0] === 'Strategy' ? { api: 'passport-jwt.Strategy', assets: algorithmsList(an, args[0]) } : undefined),
});

export function detectLibrary(an: Analyzer, origin: Origin, args: Args, isNew: boolean): Detection | undefined {
  // Values returned by a library ('#...') have no detectable calls here.
  if (origin.path.some((s) => s.startsWith('#'))) return undefined;
  const rule = isNew ? CONSTRUCTORS[origin.mod] : (CALLS[origin.mod] ?? (HASH_PACKAGES[origin.mod] ? hashPackage : undefined));
  return rule?.(an, origin.path, args, origin.mod);
}
