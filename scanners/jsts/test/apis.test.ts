// API coverage: one line per documented call. Names follow corpus/jsts/CONVENTIONS.md.
import { describe, expect, it } from 'vitest';
import { makeRepo, scanSource } from './helpers.js';
import { scan } from '../src/scan.js';

/** Names found for one call, in order; `+` separates several assets of one call. */
function run(imports: string, call: string): string {
  const src = `${imports}\n${call} // <-\n`;
  const line = imports.split('\n').length + 1;
  return scan(makeRepo({ 'a.js': src }))
    .findings.filter((f) => f.line === line)
    .map((f) => f.asset.name)
    .join(' + ');
}
const table = (imports: string, rows: [string, string][]): void => {
  it.each(rows)('%s -> %s', (call, want) => expect(run(imports, call)).toBe(want));
};
const U = 'UNRESOLVED';

describe('node:crypto', () => {
  table("const crypto = require('node:crypto');\nconst { constants, createPublicKey, generateKeyPairSync } = crypto;", [
    ["crypto.createHash('RSA-SHA256');", 'SHA-256'],
    ["crypto.createHash('blake2b512');", 'BLAKE2b-512'],
    ["crypto.createHash('sha512-256');", 'SHA-512/256'],
    ["crypto.createHash('shake256', { outputLength: 32 });", 'SHAKE256'],
    ["crypto.hash('sha1', d);", 'SHA-1'],
    ["crypto.createCipheriv('aes-256-ccm', k, iv, { authTagLength: 16 });", 'AES-256-CCM'],
    ["crypto.createCipheriv('id-aes128-GCM', k, iv);", 'AES-128-GCM'],
    ["crypto.createCipheriv('aes256', k, iv);", 'AES-256-CBC'],
    ["crypto.createCipheriv('AES-192-CTR', k, iv);", 'AES-192-CTR'],
    ["crypto.createCipheriv('camellia-256-cbc', k, iv);", 'CAMELLIA-256-CBC'],
    ["crypto.createCipheriv('aria-128-gcm', k, iv);", 'ARIA-128-GCM'],
    ["crypto.createCipheriv('des-cbc', k, iv);", 'DES-CBC'],
    ["crypto.createCipheriv('des-ede3-cfb8', k, iv);", 'DES-EDE3-CFB8'],
    ["crypto.createCipheriv('bf-ecb', k, null);", 'Blowfish-ECB'],
    ["crypto.createCipher('aes192', pw);", 'AES-192-CBC'],
    ["crypto.createSign('ecdsa-with-SHA256');", 'ECDSA'],
    ["crypto.createSign('RSA-SHA512');", 'RSASSA-PKCS1-SHA-512'],
    ["crypto.createSign('SHA256');", U],
    ["crypto.generateKeyPairSync('ml-kem-768');", 'ML-KEM-768'],
    ["crypto.generateKeyPairSync('ml-dsa-65');", 'ML-DSA-65'],
    ["crypto.generateKeyPairSync('slh-dsa-sha2-128s');", 'SLH-DSA-SHA2-128s'],
    ["crypto.generateKeyPairSync('ec', { namedCurve: 'brainpoolP256r1' });", 'ECDSA-brainpoolP256r1'],
    ["crypto.generateKeyPairSync('dh', { group: 'modp14' });", 'DH-2048'],
    ["crypto.generateKeySync('aes', { length: 256 });", 'AES-256'],
    ["crypto.generateKeySync('hmac', { length: 256 });", 'HMAC'],
    ["crypto.argon2Sync('argon2id', { message });", 'Argon2id'],
    ["crypto.getDiffieHellman('modp15');", 'DH-3072'],
    ["crypto.publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, d);", 'RSA-OAEP'],
    ["crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, d);", 'RSAES-PKCS1'],
    ['crypto.privateDecrypt({ key, padding: p }, d);', U],
    ["crypto.publicEncrypt({ key, oaepHash: 'sha256' }, d);", 'RSA-OAEP'],
    ['crypto.publicEncrypt(createPublicKey(pem), d);', 'RSA-OAEP'],
    ["crypto.publicEncrypt(fs.readFileSync('k.pem'), d);", 'RSA-OAEP'],
    ['crypto.publicEncrypt(process.env.PUBLIC_KEY, d);', 'RSA-OAEP'],
    ['crypto.publicEncrypt(key, d);', U],
    ['crypto.privateEncrypt(key, d);', 'RSA'],
    ["crypto.diffieHellman({ privateKey: generateKeyPairSync('x25519').privateKey, publicKey: peer });", 'X25519 + X25519'],
    ['crypto.diffieHellman({ privateKey, publicKey });', U],
    ['crypto.randomUUID();', ''],
    ['crypto.randomInt(10);', ''],
    ["crypto.getCipherInfo('aes-256-gcm');", ''],
    ['crypto.timingSafeEqual(a, b);', ''],
  ]);

  it('compatible packages keep their own API id', () => {
    const r = scan(makeRepo({ 'a.js': "const c = require('crypto-browserify');\nc.createHash('md5');\n" }));
    expect(r.findings.map((f) => `${f.asset.name} ${f.api}`)).toEqual(['MD5 crypto-browserify.createHash']);
  });

  it('typed key parameters select the documented default padding', () => {
    const src = [
      "import { publicEncrypt, KeyObject, constants } from 'node:crypto';",
      'export const a = (k: string | Buffer, d: Buffer) => publicEncrypt(k, d);',
      'export const b = (k: KeyObject, d: Buffer) => publicEncrypt(k, d);',
      'export const c = (k: RsaOptions, d: Buffer) => publicEncrypt(k, d);',
      '',
    ].join('\n');
    expect(scanSource(src, 'a.ts')).toEqual(['a.ts:2 RSA-OAEP resolved', 'a.ts:3 RSA-OAEP resolved', 'a.ts:4 UNRESOLVED unresolved']);
  });

  it('follows a promisified key generation to sign()', () => {
    const src = [
      "const { generateKeyPair, sign } = require('crypto');",
      "const gen = require('util').promisify(generateKeyPair);",
      'async function f(d) {',
      "  const { privateKey } = await gen('ed25519');",
      '  return sign(null, d, privateKey);',
      '}',
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:4 Ed25519 resolved', 'index.js:5 Ed25519 resolved']);
  });
});

describe('WebCrypto', () => {
  table("const GCM = { name: 'AES-GCM', length: 256 };\nconst { subtle } = globalThis.crypto;\nconst DIGEST = 'SHA-256';", [
    ['subtle.digest(DIGEST, d);', 'SHA-256'],
    ['subtle.generateKey(GCM, true, []);', 'AES-256-GCM'],
    ['subtle.encrypt({ ...GCM, iv }, k, d);', 'AES-GCM'],
    ["subtle.importKey('raw', r, 'AES-GCM', false, []);", 'AES-GCM'],
    ["subtle.importKey('raw', r, { name: 'PBKDF2' }, false, []);", ''],
    ["subtle.deriveKey({ name: 'ECDH', public: p }, k, 'HKDF', false, []);", 'ECDH'],
    ["subtle.deriveKey({ name: 'PBKDF2', hash: { name: 'SHA-256' }, salt, iterations }, k, { name: 'HMAC', hash: 'SHA-512' }, false, []);", 'PBKDF2-HMAC-SHA-256 + HMAC-SHA-512'],
    ["subtle.deriveBits({ name: 'X25519', public: p }, k, 256);", 'X25519'],
    ["subtle.wrapKey('raw', k, w, 'AES-KW');", 'AES-KW'],
    ["subtle.unwrapKey('raw', b, w, { name: 'RSA-OAEP' }, { name: 'AES-CBC', length: 256 }, true, []);", 'RSA-OAEP + AES-256-CBC'],
    ["subtle.generateKey({ name: 'ML-KEM-768' }, true, []);", 'ML-KEM-768'],
    ["subtle.encapsulateKey('ML-KEM-768', k, 'AES-GCM', true, []);", 'ML-KEM-768 + AES-GCM'],
    ["subtle.sign('ML-DSA-65', k, d);", 'ML-DSA-65'],
    ["subtle.encrypt({ name: 'ChaCha20-Poly1305', iv }, k, d);", 'ChaCha20-Poly1305'],
    ["subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, hash: 'SHA-256' }, true, []);", 'RSA-3072'],
    ["subtle.exportKey('raw', k);", ''],
  ]);
  it('libraries that provide the global object', () => {
    expect(run("import { Crypto } from '@peculiar/webcrypto';\nconst crypto = new Crypto();", "crypto.subtle.digest('SHA-1', d);")).toBe('SHA-1');
  });
});

describe('jose', () => {
  table("import * as jose from 'jose';\nimport { EncryptJWT, CompactEncrypt, CompactSign, GeneralSign, SignJWT, jwtDecrypt } from 'jose';", [
    ["new EncryptJWT(c).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(k);", 'AES-256-GCM'],
    ["new CompactEncrypt(c).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A128CBC-HS256' }).encrypt(k);", 'RSA-OAEP + AES-128-CBC'],
    ["new CompactSign(c).setProtectedHeader({ alg: 'ES384' }).sign(k);", 'ECDSA-P-384'],
    ["new GeneralSign(c).addSignature(k).setProtectedHeader({ alg: 'EdDSA' }).sign();", 'Ed25519'],
    ["new SignJWT(c).setIssuer('x').setAudience('y').setProtectedHeader({ alg: 'PS384' }).sign(k);", 'RSA-PSS-SHA-384'],
    ['new SignJWT(c).setProtectedHeader(h).sign(k);', U],
    ["jwtDecrypt(t, k, { keyManagementAlgorithms: ['ECDH-ES'], contentEncryptionAlgorithms: ['A256GCM'] });", 'ECDH + AES-256-GCM'],
    ['jwtDecrypt(t, k);', U],
    ["jose.compactVerify(t, k, { algorithms: ['RS256', 'PS256'] });", 'RSASSA-PKCS1-SHA-256 + RSA-PSS-SHA-256'],
    ["jose.generateSecret('HS512');", 'HMAC-SHA-512'],
    ["jose.generateKeyPair('ML-DSA-65');", 'ML-DSA-65'],
    ["jose.generateKeyPair('RSA1_5');", 'RSAES-PKCS1'],
    ['jose.decodeJwt(t);', ''],
  ]);
});

describe('jsonwebtoken', () => {
  table("import jwt from 'jsonwebtoken';\nconst ASYM = ['RS256', 'ES256'];\nconst BASE = { expiresIn: '1h' };\nfunction done() {}", [
    ["jwt.sign(p, k, { ...BASE, algorithm: 'RS512' });", 'RSASSA-PKCS1-SHA-512'],
    ['jwt.sign(p, k, BASE);', 'HMAC-SHA-256'],
    ['jwt.sign(p, k, done);', 'HMAC-SHA-256'],
    ['jwt.sign(p, k, undefined);', 'HMAC-SHA-256'],
    ["jwt.sign(p, k, { header: { alg: 'ES256' } });", 'ECDSA-P-256'],
    ["jwt.sign(p, k, { header: { kid: 'x' } });", 'HMAC-SHA-256'],
    ['jwt.sign(p, k, options);', U],
    ['jwt.verify(t, k, { algorithms: ASYM });', 'RSASSA-PKCS1-SHA-256 + ECDSA-P-256'],
    ["jwt.verify(t, k, { algorithms: [...ASYM, 'HS256'] });", 'RSASSA-PKCS1-SHA-256 + ECDSA-P-256 + HMAC-SHA-256'],
    ['jwt.verify(t, k, { algorithms: [...ASYM, x] });', U],
    ['jwt.verify(t, k, done);', U],
    ['jwt.decode(t);', ''],
  ]);
});

describe('node-forge', () => {
  table("const forge = require('node-forge');\nconst mac = forge.hmac.create();\nconst md = forge.md.sha256.create();\nconst pub = forge.pki.publicKeyFromPem(pem);\nconst pair = forge.pki.rsa.generateKeyPair({ bits: 2048 });", [
    ["mac.start('sha256', k);", 'HMAC-SHA-256'],
    ['mac.start(null, k);', ''],
    ['mac.update(d);', ''],
    ['forge.md.sha512.sha256.create();', 'SHA-512/256'],
    ['forge.pkcs5.pbkdf2(p, s, 1000, 32);', 'PBKDF2-HMAC-SHA-1'],
    ["forge.pkcs5.pbkdf2(p, s, 1000, 32, 'sha512');", 'PBKDF2-HMAC-SHA-512'],
    ['forge.pkcs5.pbkdf2(p, s, 1000, 32, md);', 'PBKDF2-HMAC-SHA-256'],
    ['forge.random.getBytesSync(16);', 'CSPRNG'],
    ["pub.encrypt(d, 'RSA-OAEP');", 'RSA-OAEP'],
    ['pub.encrypt(d);', 'RSAES-PKCS1'],
    ['pair.privateKey.sign(md);', 'RSASSA-PKCS1-SHA-256'],
    ['pair.publicKey.verify(md.digest().bytes(), s);', 'RSASSA-PKCS1'],
    ['forge.pki.ed25519.sign({ message, privateKey });', 'Ed25519'],
    ["forge.cipher.createDecipher('AES-GCM', k);", 'AES-GCM'],
    ['forge.util.bytesToHex(b);', ''],
  ]);
});

describe('noble', () => {
  table(
    [
      "import { hmac } from '@noble/hashes/hmac';",
      "import { sha256 } from '@noble/hashes/sha2.js';",
      "import { blake2b, blake3, keccak_256, hkdf, pbkdf2, argon2id, randomBytes, scrypt } from '@noble/hashes/x';",
      "import { gcm, xchacha20poly1305 } from '@noble/ciphers/x';",
      "import { schnorr, secp256k1, x25519, p384, ed25519 } from '@noble/curves/x';",
      "import { ml_kem768, ml_dsa65, slh_dsa_shake_256f } from '@noble/post-quantum/x';",
      "import * as secp from '@noble/secp256k1';",
      "import * as ed from '@noble/ed25519';",
    ].join('\n'),
    [
      ['hmac(sha256, k, m);', 'HMAC-SHA-256'],
      ['hkdf(sha256, k, s, i, 32);', 'HKDF-SHA-256'],
      ['pbkdf2(sha256, p, s, { c: 1 });', 'PBKDF2-HMAC-SHA-256'],
      ['scrypt(p, s, o);', 'scrypt'],
      ['argon2id(p, s, o);', 'Argon2id'],
      ['blake2b(m);', 'BLAKE2b-512'],
      ['blake2b(m, { dkLen: 32 });', 'BLAKE2b-256'],
      ['blake3(m);', 'BLAKE3'],
      ['keccak_256(m);', 'Keccak-256'],
      ['randomBytes(32);', 'CSPRNG'],
      ['gcm(k, n).encrypt(d);', 'AES-GCM'],
      ['xchacha20poly1305(k, n);', 'XChaCha20-Poly1305'],
      ['schnorr.sign(m, k);', 'Schnorr-secp256k1'],
      ['secp256k1.getSharedSecret(a, b);', 'ECDH-secp256k1'],
      ['p384.getSharedSecret(a, b);', 'ECDH-P-384'],
      ['x25519.getSharedSecret(a, b);', 'X25519'],
      ['ed25519.getPublicKey(k);', ''],
      ['ml_kem768.encapsulate(pk);', 'ML-KEM-768'],
      ['ml_dsa65.sign(sk, m);', 'ML-DSA-65'],
      ['slh_dsa_shake_256f.verify(pk, m, s);', 'SLH-DSA-SHAKE-256f'],
      ['secp.signAsync(m, k);', 'ECDSA-secp256k1'],
      ['ed.verifyAsync(s, m, k);', 'Ed25519'],
    ],
  );
});

describe('crypto-js', () => {
  table("const CryptoJS = require('crypto-js');\nimport AES from 'crypto-js/aes';\nimport ecb from 'crypto-js/mode-ecb';\nimport sha256 from 'crypto-js/sha256';\nconst aesOpts = { mode: CryptoJS.mode.CBC };", [
    ["CryptoJS.AES.encrypt('m', k);", 'AES-CBC'],
    ['CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 });', 'AES-ECB'],
    ['CryptoJS.AES.decrypt(m, k, { mode: CryptoJS.mode.CTR });', 'AES-CTR'],
    ['CryptoJS.AES.decrypt(m, k, opts);', U],
    ['CryptoJS.AES.encrypt(m, k, aesOpts);', 'AES-CBC'],
    ['AES.encrypt(m, k, { mode: ecb });', 'AES-ECB'],
    ['CryptoJS.TripleDES.encrypt(m, k);', 'DES-EDE3-CBC'],
    ['CryptoJS.RC4.encrypt(m, k);', 'RC4'],
    ['CryptoJS.MD5(m).toString();', 'MD5'],
    ['sha256(m);', 'SHA-256'],
    ['CryptoJS.HmacSHA512(m, k);', 'HMAC-SHA-512'],
    ['CryptoJS.SHA3(m, { outputLength: 256 });', 'Keccak-256'],
    ['CryptoJS.PBKDF2(p, s, { keySize: 8, hasher: CryptoJS.algo.SHA512 });', 'PBKDF2-HMAC-SHA-512'],
    ['CryptoJS.PBKDF2(p, s, { keySize: 8 });', 'PBKDF2'],
    ['CryptoJS.algo.HMAC.create(CryptoJS.algo.SHA256, k);', 'HMAC-SHA-256'],
    ['CryptoJS.lib.WordArray.random(16);', 'CSPRNG'],
    ['CryptoJS.enc.Hex.parse(s);', ''],
  ]);
});

describe('other packages', () => {
  const B = "const nacl = require('tweetnacl');\nconst sodium = require('libsodium-wrappers');\nconst native = require('sodium-native');\nconst { ec: EC, eddsa } = require('elliptic');\nconst argon2 = require('argon2');\nconst NodeRSA = require('node-rsa');";
  table(B, [
    ['nacl.secretbox(m, n, k);', 'XSalsa20-Poly1305'],
    ['nacl.box(m, n, pk, sk);', 'X25519 + XSalsa20-Poly1305'],
    ['nacl.sign.detached.verify(m, s, k);', 'Ed25519'],
    ['nacl.sign.keyPair();', 'Ed25519'],
    ['nacl.hash(m);', 'SHA-512'],
    ['nacl.auth(m, k);', 'HMAC-SHA-512-256'],
    ['nacl.scalarMult.base(sk);', 'X25519'],
    ['sodium.crypto_secretbox_easy(m, n, k);', 'XSalsa20-Poly1305'],
    ['sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(m, a, null, n, k);', 'XChaCha20-Poly1305'],
    ['sodium.crypto_sign_detached(m, k);', 'Ed25519'],
    ['sodium.crypto_generichash(32, m);', 'BLAKE2b-256'],
    ['sodium.crypto_generichash(64, m);', 'BLAKE2b-512'],
    ['sodium.crypto_generichash(n, m);', 'BLAKE2b'],
    ['native.crypto_generichash(Buffer.alloc(32), m);', 'BLAKE2b-256'],
    ['native.crypto_generichash(new Uint8Array(64), m);', 'BLAKE2b-512'],
    ['native.crypto_generichash(out, m);', 'BLAKE2b'],
    ['sodium.crypto_pwhash(32, p, s, 2, 65536, sodium.crypto_pwhash_ALG_ARGON2ID13);', 'Argon2id'],
    ['sodium.crypto_pwhash(32, p, s, 2, 65536, alg);', 'Argon2'],
    ['sodium.randombytes_buf(24);', 'CSPRNG'],
    ['sodium.to_hex(b);', ''],
    ["new EC('secp256k1');", 'ECDSA-secp256k1'],
    ["new eddsa('ed25519');", 'Ed25519'],
    ['new EC(curve);', U],
    ['argon2.hash(p);', 'Argon2id'],
    ['argon2.hash(p, { type: argon2.argon2i });', 'Argon2i'],
    ['argon2.hash(p, opts);', U],
    ['argon2.verify(h, p);', 'Argon2'],
    ['new NodeRSA({ b: 2048 });', 'RSA-2048'],
    ['new NodeRSA(pem);', ''],
  ]);
  it.each<[string, string, string]>([
    ["const md5 = require('md5');", 'md5(x);', 'MD5'],
    ["import { sha256 } from 'js-sha256';", 'sha256.hmac(k, m);', 'HMAC-SHA-256'],
    ["import { keccak256 } from 'js-sha3';", 'keccak256(m);', 'Keccak-256'],
    ["const createHash = require('create-hash');", "createHash('sha1');", 'SHA-1'],
    ["const createHmac = require('create-hmac');", "createHmac('sha256', k);", 'HMAC-SHA-256'],
    ["const shajs = require('sha.js');", "shajs('sha256');", 'SHA-256'],
    ["const hash = require('hash.js');", 'hash.hmac(hash.sha256, k);', 'HMAC-SHA-256'],
    ["const { pbkdf2Sync } = require('pbkdf2');", "pbkdf2Sync(p, s, 1, 32, 'sha512');", 'PBKDF2-HMAC-SHA-512'],
    ["const secp = require('secp256k1');", 'secp.ecdsaSign(m, k);', 'ECDSA-secp256k1'],
    ["const aesjs = require('aes-js');", 'new aesjs.ModeOfOperation.ctr(k, c);', 'AES-CTR'],
    ["const jsSHA = require('jssha');", "new jsSHA('SHA-256', 'TEXT', { hmacKey: k });", 'HMAC-SHA-256'],
    ["const { KJUR } = require('jsrsasign');", "new KJUR.crypto.Signature({ alg: 'SHA256withRSA' });", 'RSASSA-PKCS1-SHA-256'],
    ["const { expressjwt } = require('express-jwt');", "expressjwt({ secret, algorithms: ['HS256'] });", 'HMAC-SHA-256'],
    ["const { createSigner } = require('fast-jwt');", "createSigner({ key, algorithm: 'ES256' });", 'ECDSA-P-256'],
    ["const jwt = require('jwt-simple');", 'jwt.encode(p, k);', 'HMAC-SHA-256'],
    ["import { Strategy } from 'passport-jwt';", "new Strategy({ algorithms: ['RS256'] }, cb);", 'RSASSA-PKCS1-SHA-256'],
    ["import { sha256, createHMAC, createSHA1 } from 'hash-wasm';", 'createHMAC(createSHA1(), k);', 'HMAC-SHA-1 + SHA-1'],
    ["import * as Crypto from 'expo-crypto';", 'Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, s);', 'SHA-256'],
    ["import bcrypt from '@node-rs/bcrypt';", 'bcrypt.verify(p, h);', 'bcrypt'],
    ["const md5 = require('./md5');", 'md5(x);', ''],
    ["const nacl = require('tweetnacl-util');", 'nacl.hash(x);', ''],
    ["import type { AES } from 'crypto-js';", 'AES.encrypt(m, k);', ''],
  ])('%s %s -> %s', (imports, call, want) => expect(run(imports, call)).toBe(want));
});
