// Canonical algorithm names and CycloneDX 1.7 algorithmProperties.
// Mirrors corpus/jsts/CONVENTIONS.md section 4. Every builder returns an Asset;
// nothing here guesses: a missing parameter yields a family-level name.

export interface AlgorithmProperties {
  primitive: string;
  algorithmFamily?: string;
  parameterSetIdentifier?: string;
  ellipticCurve?: string;
  mode?: string;
  padding?: string;
  nistQuantumSecurityLevel?: number;
}

export interface ProtocolProperties {
  type: 'tls';
  version?: string;
  cipherSuites?: { name: string }[];
}

export interface Asset {
  name: string;
  /** Algorithm assets; empty primitive for protocols. */
  props: AlgorithmProperties;
  /** Set for protocol assets (TLS configuration). */
  protocol?: ProtocolProperties;
  resolution: 'resolved' | 'unresolved';
  keySize?: string;
}

/** Builds properties in a fixed key order (deterministic JSON output). */
function p(
  primitive: string,
  o: Omit<AlgorithmProperties, 'primitive'> = {},
): AlgorithmProperties {
  const out: AlgorithmProperties = { primitive };
  if (o.algorithmFamily !== undefined) out.algorithmFamily = o.algorithmFamily;
  if (o.parameterSetIdentifier !== undefined) out.parameterSetIdentifier = o.parameterSetIdentifier;
  if (o.ellipticCurve !== undefined) out.ellipticCurve = o.ellipticCurve;
  if (o.mode !== undefined) out.mode = o.mode;
  if (o.padding !== undefined) out.padding = o.padding;
  if (o.nistQuantumSecurityLevel !== undefined) out.nistQuantumSecurityLevel = o.nistQuantumSecurityLevel;
  return out;
}

function resolved(name: string, props: AlgorithmProperties, keySize?: string): Asset {
  const a: Asset = { name, props, resolution: 'resolved' };
  if (keySize !== undefined) a.keySize = keySize;
  return a;
}

export function unresolved(primitive: string): Asset {
  return { name: 'UNRESOLVED', props: p(primitive), resolution: 'unresolved' };
}

// ---- hashes -----------------------------------------------------------------

export interface HashInfo {
  name: string;
  props: AlgorithmProperties;
}

/**
 * A lookup table without a prototype. Keys come from scanned code: with a plain
 * object, names such as "constructor" or "__proto__" would find Object members.
 */
export function table<T>(entries: Record<string, T>): Record<string, T> {
  return Object.assign(Object.create(null) as Record<string, T>, entries);
}

const HASHES: Record<string, HashInfo> = table({});
function defHash(keys: string[], name: string, family?: string, param?: string, primitive = 'hash'): void {
  const info: HashInfo = { name, props: p(primitive, { algorithmFamily: family, parameterSetIdentifier: param }) };
  for (const k of keys) HASHES[k] = info;
}
defHash(['md5'], 'MD5', 'MD5');
defHash(['md4'], 'MD4', 'MD4');
defHash(['sha1', 'sha'], 'SHA-1', 'SHA-1');
defHash(['sha224'], 'SHA-224', 'SHA-2', '224');
defHash(['sha256'], 'SHA-256', 'SHA-2', '256');
defHash(['sha384'], 'SHA-384', 'SHA-2', '384');
defHash(['sha512'], 'SHA-512', 'SHA-2', '512');
defHash(['sha512224', 'sha512/224'], 'SHA-512/224', 'SHA-2', '224');
defHash(['sha512256', 'sha512/256'], 'SHA-512/256', 'SHA-2', '256');
defHash(['sha3224'], 'SHA3-224', 'SHA-3', '224');
defHash(['sha3256'], 'SHA3-256', 'SHA-3', '256');
defHash(['sha3384'], 'SHA3-384', 'SHA-3', '384');
defHash(['sha3512'], 'SHA3-512', 'SHA-3', '512');
defHash(['shake128'], 'SHAKE128', 'SHA-3', undefined, 'xof');
defHash(['shake256'], 'SHAKE256', 'SHA-3', undefined, 'xof');
defHash(['ripemd160', 'rmd160'], 'RIPEMD-160', 'RIPEMD');
defHash(['blake2b512'], 'BLAKE2b-512', 'BLAKE2');
defHash(['blake2s256'], 'BLAKE2s-256', 'BLAKE2');
defHash(['blake2b256'], 'BLAKE2b-256', 'BLAKE2');
defHash(['blake2b'], 'BLAKE2b', 'BLAKE2'); // output length not stated
defHash(['blake2s'], 'BLAKE2s', 'BLAKE2');
defHash(['blake3'], 'BLAKE3', 'BLAKE3');
defHash(['whirlpool'], 'Whirlpool', 'Whirlpool');
defHash(['sm3'], 'SM3');
defHash(['md2'], 'MD2', 'MD2');
// Keccak before standardisation (Ethereum, CryptoJS.SHA3): not SHA-3, so no family.
defHash(['keccak'], 'Keccak');
defHash(['keccak224'], 'Keccak-224');
defHash(['keccak256'], 'Keccak-256');
defHash(['keccak384'], 'Keccak-384');
defHash(['keccak512'], 'Keccak-512');

/** Normalises 'sha256', 'SHA-256', 'sha_256', 'sha3-256' etc. */
export function canonHash(raw: string): HashInfo | undefined {
  const s = raw.toLowerCase();
  // OpenSSL also lists digests under signature names (crypto.getHashes()).
  const alias = /^(?:rsa|ssl3)-(.+)$/.exec(s) ?? /^(.+)withrsaencryption$/.exec(s);
  const k = (alias ? (alias[1] === 'sha1-2' ? 'sha1' : alias[1]!) : s).replace(/[-_\s]/g, '');
  return HASHES[k];
}

export function hashAsset(raw: string): Asset {
  const h = canonHash(raw);
  if (h) return resolved(h.name, h.props);
  return resolved(raw, p('hash'));
}

/** Hash name segment for composite names (HMAC-SHA-256, PBKDF2-HMAC-SHA-512). */
function hashSegment(raw: string): string {
  return canonHash(raw)?.name ?? raw;
}

export function hmacAsset(hashRaw?: string): Asset {
  const name = hashRaw === undefined ? 'HMAC' : `HMAC-${hashSegment(hashRaw)}`;
  return resolved(name, p('mac', { algorithmFamily: 'HMAC' }));
}

export function pbkdf2Asset(hashRaw?: string): Asset {
  const name = hashRaw === undefined ? 'PBKDF2' : `PBKDF2-HMAC-${hashSegment(hashRaw)}`;
  return resolved(name, p('kdf', { algorithmFamily: 'PBKDF2' }));
}

export function hkdfAsset(hashRaw?: string): Asset {
  const name = hashRaw === undefined ? 'HKDF' : `HKDF-${hashSegment(hashRaw)}`;
  return resolved(name, p('kdf', { algorithmFamily: 'HKDF' }));
}

export const scryptAsset = (): Asset => resolved('scrypt', p('kdf'));
export const bcryptAsset = (): Asset => resolved('bcrypt', p('kdf', { algorithmFamily: 'bcrypt' }));
export const csprngAsset = (): Asset => resolved('CSPRNG', p('drbg'));
/** 'Argon2id', 'Argon2i', 'Argon2d', or 'Argon2' when the variant is not stated. */
export const argon2Asset = (variant: string): Asset => resolved(variant, p('kdf'));
export const evpKdfAsset = (): Asset => resolved('EVP_BytesToKey', p('kdf'));
export const rsaPkcs1EncAsset = (): Asset =>
  resolved('RSAES-PKCS1', p('pke', { algorithmFamily: 'RSAES-PKCS1', padding: 'pkcs1v15', nistQuantumSecurityLevel: 0 }));
export const schnorrAsset = (): Asset =>
  resolved('Schnorr-secp256k1', p('signature', { ellipticCurve: 'secg/secp256k1', nistQuantumSecurityLevel: 0 }));
export const blsAsset = (): Asset => resolved('BLS12-381', p('signature', { algorithmFamily: 'BLS', nistQuantumSecurityLevel: 0 }));

/** Argon2 variant from a constant such as 'argon2id'. */
export function argon2Variant(raw: string): Asset | undefined {
  const m = /^argon2(id|i|d)$/i.exec(raw);
  return m ? argon2Asset(`Argon2${m[1]!.toLowerCase()}`) : undefined;
}

/** Stream ciphers and their Poly1305 combinations by canonical name. */
export function streamAsset(name: string): Asset {
  const ae = name.endsWith('-Poly1305');
  const family = name.includes('ChaCha') ? (name.startsWith('ChaCha20') || name.startsWith('XChaCha20') ? 'ChaCha20' : 'ChaCha') : name.includes('Salsa') ? 'Salsa20' : undefined;
  return resolved(name, p(ae ? 'ae' : 'stream-cipher', { algorithmFamily: family }));
}

export const macAsset = (name: string, family?: string): Asset => resolved(name, p('mac', { algorithmFamily: family }));

/** Symmetric key without a mode: crypto.generateKeySync('aes', { length }). */
export function aesKeyAsset(bits: number | undefined): Asset {
  return resolved(bits === undefined ? 'AES' : `AES-${bits}`, p('block-cipher', { algorithmFamily: 'AES', parameterSetIdentifier: bits === undefined ? undefined : String(bits) }));
}

// ---- post-quantum ---------------------------------------------------------------

/** NIST security category of each parameter set (FIPS 203, 204, 205). */
const PQ_LEVEL: Record<string, number> = table({
  'ML-KEM-512': 1,
  'ML-KEM-768': 3,
  'ML-KEM-1024': 5,
  'ML-DSA-44': 2,
  'ML-DSA-65': 3,
  'ML-DSA-87': 5,
});

/** 'ml-kem-768', 'ML-DSA-65', 'ml_dsa65', 'slh_dsa_sha2_128s' -> asset; undefined for other names. */
export function pqAsset(raw: string): Asset | undefined {
  const s = raw.toLowerCase().replace(/[-_]/g, '');
  let m = /^ml(kem|dsa)(\d+)$/.exec(s);
  if (m) {
    const name = `ML-${m[1]!.toUpperCase()}-${m[2]}`;
    const level = PQ_LEVEL[name];
    if (level === undefined) return undefined;
    const kem = m[1] === 'kem';
    return resolved(name, p(kem ? 'kem' : 'signature', { algorithmFamily: kem ? 'ML-KEM' : 'ML-DSA', parameterSetIdentifier: m[2]!, nistQuantumSecurityLevel: level }));
  }
  m = /^slhdsa(sha2|shake)(128|192|256)([sf])$/.exec(s);
  if (!m) return undefined;
  const set = `${m[1]!.toUpperCase()}-${m[2]}${m[3]}`;
  return resolved(
    `SLH-DSA-${set}`,
    p('signature', { algorithmFamily: 'SLH-DSA', parameterSetIdentifier: set, nistQuantumSecurityLevel: m[2] === '128' ? 1 : m[2] === '192' ? 3 : 5 }),
  );
}

// ---- symmetric ciphers ----------------------------------------------------------

const AE_MODES = new Set(['gcm', 'ccm', 'ocb']);
const SCHEMA_MODES = new Set(['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr']);

/** AES with optional key size; mode is lower-case ('gcm', 'cbc', 'kw', ...). */
export function aesAsset(bits: number | undefined, mode: string): Asset {
  const m = mode.toLowerCase();
  const name = bits === undefined ? `AES-${m.toUpperCase()}` : `AES-${bits}-${m.toUpperCase()}`;
  let primitive = AE_MODES.has(m) ? 'ae' : 'block-cipher';
  if (m === 'kw' || m === 'kwp' || m === 'wrap' || m === 'wrap-pad') primitive = 'key-wrap';
  if (m === 'gcm-siv' || m === 'siv') primitive = 'ae';
  const schemaMode = SCHEMA_MODES.has(m) ? m : m.startsWith('cfb') ? 'cfb' : 'other';
  return resolved(
    name,
    p(primitive, {
      algorithmFamily: 'AES',
      parameterSetIdentifier: bits === undefined ? undefined : String(bits),
      mode: schemaMode,
    }),
  );
}

function desAsset(name: string, family: string, mode: string): Asset {
  return resolved(name, p('block-cipher', { algorithmFamily: family, mode }));
}

/** node:crypto / OpenSSL cipher names. */
export function nodeCipherAsset(raw: string): Asset {
  const s = raw.toLowerCase();
  const m = /^(?:id-)?aes-?(128|192|256)(?:-([a-z0-9-]+))?$/.exec(s);
  if (m) return aesAsset(Number(m[1]), m[2] ?? 'cbc');
  switch (s) {
    case 'des-ede3-cbc':
    case 'des3':
    case 'des-ede3-cbc-hmac':
      return desAsset('DES-EDE3-CBC', '3DES', 'cbc');
    case 'des-ede3':
    case 'des-ede3-ecb':
      return desAsset('DES-EDE3-ECB', '3DES', 'ecb');
    case 'des-ede-cbc':
      return desAsset('DES-EDE-CBC', '3DES', 'cbc');
    case 'des-ede':
    case 'des-ede-ecb':
      return desAsset('DES-EDE-ECB', '3DES', 'ecb');
    case 'des-cbc':
    case 'des':
      return desAsset('DES-CBC', 'DES', 'cbc');
    case 'des-ecb':
      return desAsset('DES-ECB', 'DES', 'ecb');
    case 'rc4':
    case 'rc4-40':
    case 'arcfour':
      return resolved('RC4', p('stream-cipher', { algorithmFamily: 'RC4' }));
    case 'chacha20-poly1305':
      return resolved('ChaCha20-Poly1305', p('ae', { algorithmFamily: 'ChaCha20' }));
    case 'chacha20':
      return resolved('ChaCha20', p('stream-cipher', { algorithmFamily: 'ChaCha20' }));
    case 'bf-cbc':
    case 'bf':
      return resolved('Blowfish-CBC', p('block-cipher', { algorithmFamily: 'Blowfish', mode: 'cbc' }));
    case 'chacha20-ietf':
      return streamAsset('ChaCha20');
    case 'des3-wrap':
    case 'id-smime-alg-cms3deswrap':
      return resolved('DES-EDE3-WRAP', p('key-wrap', { algorithmFamily: '3DES', mode: 'other' }));
  }
  return blockCipherAsset(s) ?? resolved(raw, p('unknown'));
}

const BLOCK_CIPHERS: Record<string, { name: string; family?: string }> = table({
  camellia: { name: 'CAMELLIA', family: 'CAMELLIA' },
  aria: { name: 'ARIA', family: 'ARIA' },
  sm4: { name: 'SM4' },
  seed: { name: 'SEED', family: 'SEED' },
  idea: { name: 'IDEA', family: 'IDEA' },
  cast5: { name: 'CAST5', family: 'CAST5' },
  cast: { name: 'CAST5', family: 'CAST5' },
  bf: { name: 'Blowfish', family: 'Blowfish' },
  blowfish: { name: 'Blowfish', family: 'Blowfish' },
  rc2: { name: 'RC2', family: 'RC2' },
  des: { name: 'DES', family: 'DES' },
  'des-ede3': { name: 'DES-EDE3', family: '3DES' },
  'des-ede': { name: 'DES-EDE', family: '3DES' },
});

/** Remaining OpenSSL block ciphers: <cipher>[-<bits>][-<mode>]; CBC when no mode is named. */
function blockCipherAsset(s: string): Asset | undefined {
  const m = /^(camellia|aria|sm4|seed|idea|cast5?|bf|blowfish|rc2|des-ede3|des-ede|des)-?(128|192|256)?(?:-(cbc|ecb|ccm|gcm|cfb|cfb1|cfb8|cfb64|cfb128|ofb|ofb128|ctr))?$/.exec(s);
  const c = m && BLOCK_CIPHERS[m[1]!];
  if (!m || !c) return undefined;
  const mode = m[3] ?? 'cbc';
  return resolved(
    [c.name, m[2], mode.toUpperCase()].filter((x) => x !== undefined).join('-'),
    p(AE_MODES.has(mode) ? 'ae' : 'block-cipher', { algorithmFamily: c.family, parameterSetIdentifier: m[2], mode: SCHEMA_MODES.has(mode) ? mode : mode.slice(0, 3) }),
  );
}

/** node-forge cipher names ('AES-CBC', '3DES-ECB', 'DES-CBC'). */
export function forgeCipherAsset(raw: string, aesBits?: number): Asset {
  const s = raw.toUpperCase();
  let m = /^AES-([A-Z]+)$/.exec(s);
  if (m) return aesAsset(aesBits, m[1]!.toLowerCase());
  m = /^3DES-(CBC|ECB)$/.exec(s);
  if (m) return desAsset(`DES-EDE3-${m[1]}`, '3DES', m[1]!.toLowerCase());
  m = /^DES-(CBC|ECB)$/.exec(s);
  if (m) return desAsset(`DES-${m[1]}`, 'DES', m[1]!.toLowerCase());
  return resolved(raw, p('unknown'));
}

// ---- asymmetric ---------------------------------------------------------------------

export interface CurveInfo {
  id: string;
  ec?: string;
}

export function canonCurve(raw: string): CurveInfo {
  switch (raw.toLowerCase().replace(/[-_]/g, '')) {
    case 'prime256v1':
    case 'p256':
    case 'secp256r1':
      return { id: 'P-256', ec: 'nist/P-256' };
    case 'secp384r1':
    case 'p384':
      return { id: 'P-384', ec: 'nist/P-384' };
    case 'secp521r1':
    case 'p521':
      return { id: 'P-521', ec: 'nist/P-521' };
    case 'prime192v1':
    case 'secp192r1':
    case 'p192':
      return { id: 'P-192', ec: 'nist/P-192' };
    case 'secp224r1':
    case 'p224':
      return { id: 'P-224', ec: 'nist/P-224' };
    case 'secp256k1':
      return { id: 'secp256k1', ec: 'secg/secp256k1' };
    case 'curve25519':
      return { id: 'Curve25519', ec: 'other/Curve25519' };
  }
  const bp = /^brainpoolp(160|192|224|256|320|384|512)([rt])1$/i.exec(raw);
  if (bp) {
    const id = `brainpoolP${bp[1]}${bp[2]!.toLowerCase()}1`;
    return { id, ec: `brainpool/${id}` };
  }
  const id = raw.toLowerCase();
  return SECG_CURVES.has(id) ? { id, ec: `secg/${id}` } : { id: raw };
}

const SECG_CURVES = new Set(
  ('secp112r1 secp112r2 secp128r1 secp128r2 secp160k1 secp160r1 secp160r2 secp192k1 secp224k1 sect113r1 sect113r2 sect131r1 sect131r2 ' +
    'sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1').split(' '),
);

const Q0 = 0;

export function ecdsaAsset(curveRaw?: string): Asset {
  if (curveRaw === undefined) return resolved('ECDSA', p('signature', { algorithmFamily: 'ECDSA', nistQuantumSecurityLevel: Q0 }));
  const c = canonCurve(curveRaw);
  return resolved(
    `ECDSA-${c.id}`,
    p('signature', { algorithmFamily: 'ECDSA', ellipticCurve: c.ec, nistQuantumSecurityLevel: Q0 }),
  );
}

export function ecdhAsset(curveRaw?: string): Asset {
  if (curveRaw === undefined) return resolved('ECDH', p('key-agree', { algorithmFamily: 'ECDH', nistQuantumSecurityLevel: Q0 }));
  const c = canonCurve(curveRaw);
  return resolved(
    `ECDH-${c.id}`,
    p('key-agree', { algorithmFamily: 'ECDH', ellipticCurve: c.ec, nistQuantumSecurityLevel: Q0 }),
  );
}

export const ed25519Asset = (): Asset =>
  resolved('Ed25519', p('signature', { algorithmFamily: 'EdDSA', ellipticCurve: 'other/Ed25519', nistQuantumSecurityLevel: Q0 }));
export const ed448Asset = (): Asset =>
  resolved('Ed448', p('signature', { algorithmFamily: 'EdDSA', ellipticCurve: 'other/Ed448', nistQuantumSecurityLevel: Q0 }));
export const x25519Asset = (): Asset =>
  resolved('X25519', p('key-agree', { algorithmFamily: 'ECDH', ellipticCurve: 'other/Curve25519', nistQuantumSecurityLevel: Q0 }));
export const x448Asset = (): Asset =>
  resolved('X448', p('key-agree', { algorithmFamily: 'ECDH', ellipticCurve: 'other/Curve448', nistQuantumSecurityLevel: Q0 }));

export type RsaScheme = 'plain' | 'oaep' | 'pkcs1' | 'pss';

/** RSA key generation. Known modulus -> RSA-<bits>; unknown -> scheme-level name. */
export function rsaKeyAsset(bits: number | undefined, scheme: RsaScheme = 'plain'): Asset {
  const fam: Record<RsaScheme, { family?: string; padding?: string; primitive: string }> = {
    plain: { primitive: 'pke' },
    oaep: { primitive: 'pke', family: 'RSAES-OAEP', padding: 'oaep' },
    pkcs1: { primitive: 'signature', family: 'RSASSA-PKCS1', padding: 'pkcs1v15' },
    pss: { primitive: 'signature', family: 'RSASSA-PSS' },
  };
  const f = fam[scheme];
  if (bits === undefined) {
    if (scheme === 'plain') return resolved('RSA', p('pke', { nistQuantumSecurityLevel: Q0 }));
    if (scheme === 'oaep') return rsaOaepAsset();
    return rsaSigAsset(scheme);
  }
  return resolved(
    `RSA-${bits}`,
    p(f.primitive, {
      algorithmFamily: f.family,
      parameterSetIdentifier: String(bits),
      padding: f.padding,
      nistQuantumSecurityLevel: Q0,
    }),
    String(bits),
  );
}

export function rsaPssKeyAsset(bits: number | undefined): Asset {
  if (bits === undefined) return rsaSigAsset('pss');
  return resolved(
    `RSA-PSS-${bits}`,
    p('signature', { algorithmFamily: 'RSASSA-PSS', parameterSetIdentifier: String(bits), nistQuantumSecurityLevel: Q0 }),
    String(bits),
  );
}

export function rsaOaepAsset(): Asset {
  return resolved('RSA-OAEP', p('pke', { algorithmFamily: 'RSAES-OAEP', padding: 'oaep', nistQuantumSecurityLevel: Q0 }));
}

export function rsaSigAsset(scheme: 'pkcs1' | 'pss', hashRaw?: string): Asset {
  const base = scheme === 'pkcs1' ? 'RSASSA-PKCS1' : 'RSA-PSS';
  const name = hashRaw === undefined ? base : `${base}-${hashSegment(hashRaw)}`;
  return resolved(
    name,
    scheme === 'pkcs1'
      ? p('signature', { algorithmFamily: 'RSASSA-PKCS1', padding: 'pkcs1v15', nistQuantumSecurityLevel: Q0 })
      : p('signature', { algorithmFamily: 'RSASSA-PSS', nistQuantumSecurityLevel: Q0 }),
  );
}

export function dsaAsset(bits: number | undefined): Asset {
  return resolved(
    bits === undefined ? 'DSA' : `DSA-${bits}`,
    p('signature', {
      algorithmFamily: 'DSA',
      parameterSetIdentifier: bits === undefined ? undefined : String(bits),
      nistQuantumSecurityLevel: Q0,
    }),
    bits === undefined ? undefined : String(bits),
  );
}

export function dhAsset(bits: number | undefined): Asset {
  return resolved(
    bits === undefined ? 'DH' : `DH-${bits}`,
    p('key-agree', {
      algorithmFamily: 'FFDH',
      parameterSetIdentifier: bits === undefined ? undefined : String(bits),
      nistQuantumSecurityLevel: Q0,
    }),
    bits === undefined ? undefined : String(bits),
  );
}

/** RFC 3526 / RFC 2409 MODP groups accepted by crypto.getDiffieHellman. */
export const MODP_BITS: Record<string, number> = table({
  modp1: 768,
  modp2: 1024,
  modp5: 1536,
  modp14: 2048,
  modp15: 3072,
  modp16: 4096,
  modp17: 6144,
  modp18: 8192,
});

/** Generic resolved name for a constant the catalogue does not know (not a guess). */
export function opaqueAsset(raw: string, primitive: string): Asset {
  return resolved(raw, p(primitive));
}

// ---- JOSE / JWS -----------------------------------------------------------------------

/** Maps a JWS/JWE `alg` (or jose generateSecret/generateKeyPair alg) to an asset. */
export function jwsAlgAsset(alg: string): Asset {
  let m = /^HS(256|384|512)$/.exec(alg);
  if (m) return hmacAsset(`sha${m[1]}`);
  m = /^RS(256|384|512)$/.exec(alg);
  if (m) return rsaSigAsset('pkcs1', `sha${m[1]}`);
  m = /^PS(256|384|512)$/.exec(alg);
  if (m) return rsaSigAsset('pss', `sha${m[1]}`);
  switch (alg) {
    case 'ES256':
      return ecdsaAsset('P-256');
    case 'ES384':
      return ecdsaAsset('P-384');
    case 'ES512':
      return ecdsaAsset('P-521');
    case 'ES256K':
      return ecdsaAsset('secp256k1');
    case 'EdDSA':
    case 'Ed25519':
      return ed25519Asset();
    case 'Ed448':
      return ed448Asset();
    case 'RSA1_5':
      return rsaPkcs1EncAsset();
    case 'X25519':
      return x25519Asset();
    case 'RSA-OAEP':
    case 'RSA-OAEP-256':
    case 'RSA-OAEP-384':
    case 'RSA-OAEP-512':
      return rsaOaepAsset();
    case 'ECDH-ES':
    case 'ECDH-ES+A128KW':
    case 'ECDH-ES+A192KW':
    case 'ECDH-ES+A256KW':
      return ecdhAsset();
  }
  m = /^A(128|192|256)(GCM|KW|GCMKW)$/.exec(alg);
  if (m) return aesAsset(Number(m[1]), m[2] === 'GCMKW' ? 'gcm' : m[2]!.toLowerCase());
  m = /^A(128|192|256)CBC-HS(256|384|512)$/.exec(alg);
  if (m) return aesAsset(Number(m[1]), 'cbc');
  m = /^PBES2-HS(256|384|512)\+A(?:128|192|256)KW$/.exec(alg);
  if (m) return pbkdf2Asset(`sha${m[1]}`);
  return (/^(?:ML|SLH)-DSA-/.test(alg) ? pqAsset(alg) : undefined) ?? opaqueAsset(alg, 'unknown');
}

// ---- TLS (CONVENTIONS section 11.1) ---------------------------------------------------------

function protocolAsset(name: string, protocol: ProtocolProperties, resolution: Asset['resolution'] = 'resolved'): Asset {
  return { name, props: { primitive: '' }, protocol, resolution };
}

export const tlsVersionAsset = (version: string): Asset => protocolAsset(`TLS ${version}`, { type: 'tls', version });
/** `names` are sorted and unique: the same list is the same asset. */
export const tlsSuitesAsset = (names: readonly string[]): Asset => protocolAsset('TLS', { type: 'tls', cipherSuites: names.map((name) => ({ name })) });
export const unresolvedProtocol = (): Asset => protocolAsset('UNRESOLVED', { type: 'tls' }, 'unresolved');

/** Hybrid key agreement groups: ML-KEM with an elliptic curve. */
const HYBRID_GROUPS: Record<string, { name: string; set: string; curve: string; level: number }> = table({
  x25519mlkem768: { name: 'X25519MLKEM768', set: '768', curve: 'other/Curve25519', level: 3 },
  secp256r1mlkem768: { name: 'SecP256r1MLKEM768', set: '768', curve: 'nist/P-256', level: 3 },
  secp384r1mlkem1024: { name: 'SecP384r1MLKEM1024', set: '1024', curve: 'nist/P-384', level: 5 },
});

/** One group of the ecdhCurve option; 'auto' names none. */
export function tlsGroupAsset(raw: string): Asset | undefined {
  const s = raw.toLowerCase();
  if (s === 'auto') return undefined;
  if (s === 'x25519') return x25519Asset();
  if (s === 'x448') return x448Asset();
  const h = HYBRID_GROUPS[s];
  if (h) {
    return resolved(h.name, p('kem', { algorithmFamily: 'ML-KEM', parameterSetIdentifier: h.set, ellipticCurve: h.curve, nistQuantumSecurityLevel: h.level }));
  }
  const ffdhe = /^ffdhe(2048|3072|4096|6144|8192)$/.exec(s);
  if (ffdhe) return dhAsset(Number(ffdhe[1]));
  return pqAsset(raw) ?? ecdhAsset(raw);
}

/** One entry of the sigalgs option. */
export function tlsSigalgAsset(raw: string): Asset {
  const s = raw.toLowerCase();
  let m = /^(?:rsa\+(sha\d+)|rsa_pkcs1_(sha\d+))$/.exec(s);
  if (m) return rsaSigAsset('pkcs1', m[1] ?? m[2]);
  m = /^(?:(?:rsa-pss|pss)\+(sha\d+)|rsa_pss_(?:rsae|pss)_(sha\d+))$/.exec(s);
  if (m) return rsaSigAsset('pss', m[1] ?? m[2]);
  if (/^ecdsa(?:\+sha\d+|_sha1)$/.test(s)) return ecdsaAsset();
  m = /^ecdsa_(secp256r1|secp384r1|secp521r1)_sha\d+$/.exec(s);
  if (m) return ecdsaAsset(m[1]);
  m = /^ecdsa_(brainpoolp(?:256|384|512)r1)tls13_sha\d+$/.exec(s);
  if (m) return ecdsaAsset(m[1]!.replace('brainpoolp', 'brainpoolP'));
  if (/^dsa(?:\+sha\d+|_sha\d+)$/.test(s)) return dsaAsset(undefined);
  if (s === 'ed25519') return ed25519Asset();
  if (s === 'ed448') return ed448Asset();
  return pqAsset(raw) ?? opaqueAsset(raw, 'signature');
}
