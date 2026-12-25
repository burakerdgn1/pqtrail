// Contract cases from corpus/jsts/CONVENTIONS.md that the scanner must honour.
import { describe, expect, it } from 'vitest';
import { scanSource } from './helpers.js';

describe('CONVENTIONS 10.3: uncrypto and isomorphic-webcrypto are WebCrypto', () => {
  it.each([
    ["import { crypto } from 'uncrypto';\ncrypto.subtle.digest('SHA-256', d);\n", 'index.js:2 SHA-256 resolved'],
    ["import * as u from 'uncrypto';\nu.crypto.subtle.digest('SHA-1', d);\n", 'index.js:2 SHA-1 resolved'],
    ["const { crypto } = require('isomorphic-webcrypto');\ncrypto.subtle.digest('SHA-384', d);\n", 'index.js:2 SHA-384 resolved'],
    ["const u = require('isomorphic-webcrypto');\nu.crypto.getRandomValues(a);\n", 'index.js:2 CSPRNG resolved'],
  ])('%s', (src, want) => {
    expect(scanSource(src)).toEqual([want]);
  });
});

describe('CONVENTIONS 10.3: libsodium box and secretbox C names', () => {
  it.each([
    [
      "const s = require('sodium-native');\ns.crypto_box(c, m, n, pk, sk);\n",
      ['index.js:2 X25519 resolved', 'index.js:2 XSalsa20-Poly1305 resolved'],
    ],
    [
      "const s = require('sodium-native');\ns.crypto_box_open(m, c, n, pk, sk);\n",
      ['index.js:2 X25519 resolved', 'index.js:2 XSalsa20-Poly1305 resolved'],
    ],
    ["const s = require('sodium-native');\ns.crypto_secretbox(c, m, n, k);\n", ['index.js:2 XSalsa20-Poly1305 resolved']],
    ["const s = require('sodium-native');\ns.crypto_secretbox_open(m, c, n, k);\n", ['index.js:2 XSalsa20-Poly1305 resolved']],
    [
      "const s = require('libsodium-wrappers');\ns.crypto_box(c, m, n, pk, sk);\n",
      ['index.js:2 X25519 resolved', 'index.js:2 XSalsa20-Poly1305 resolved'],
    ],
    ["const s = require('libsodium-wrappers');\ns.crypto_secretbox(c, m, n, k);\n", ['index.js:2 XSalsa20-Poly1305 resolved']],
  ])('%s', (src, want) => {
    expect(scanSource(src)).toEqual(want);
  });
});

describe('CONVENTIONS 11.3: hkdfSync output length names AES', () => {
  it('uses hkdfSync length for @noble/ciphers', () => {
    const src = [
      "const { gcm } = require('@noble/ciphers/aes');",
      "const crypto = require('crypto');",
      "const k = crypto.hkdfSync('sha256', ikm, salt, info, 32);",
      'gcm(k, nonce);',
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:3 HKDF-SHA-256 resolved', 'index.js:4 AES-256-GCM resolved']);
  });

  it('uses hkdfSync length for node-forge createCipher', () => {
    const src = [
      "const forge = require('node-forge');",
      "const crypto = require('crypto');",
      "const k = crypto.hkdfSync('sha256', ikm, salt, info, 32);",
      "forge.cipher.createCipher('AES-CBC', k);",
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:3 HKDF-SHA-256 resolved', 'index.js:4 AES-256-CBC resolved']);
  });

  it('uses pbkdf2Sync length for crypto-js AES', () => {
    const src = [
      "const C = require('crypto-js');",
      "const crypto = require('crypto');",
      "const k = crypto.pbkdf2Sync('p', 's', 1, 32, 'sha256');",
      "C.AES.encrypt('m', k);",
      '',
    ].join('\n');
    expect(scanSource(src)).toEqual(['index.js:3 PBKDF2-HMAC-SHA-256 resolved', 'index.js:4 AES-256-CBC resolved']);
  });
});

describe('CONVENTIONS traps: lookalikes are not counted', () => {
  it('does not treat global crypto.crypto as WebCrypto', () => {
    expect(scanSource("crypto.crypto.subtle.digest('SHA-256', d);\n")).toEqual([]);
  });

  it('does not count unbound uncrypto or sodium-native names', () => {
    expect(scanSource("const uncrypto = { crypto: { subtle: { digest() {} } } };\nuncrypto.crypto.subtle.digest('SHA-256', d);\n")).toEqual([]);
    expect(scanSource("const s = { crypto_box() {}, crypto_secretbox() {} };\ns.crypto_box(c, m, n, pk, sk);\ns.crypto_secretbox(c, m, n, k);\n")).toEqual([]);
  });
});

