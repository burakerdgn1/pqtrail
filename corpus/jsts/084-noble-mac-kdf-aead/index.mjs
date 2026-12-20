import { hmac } from '@noble/hashes/hmac.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';

export const tag = (k, m) => hmac(sha256, k, m);
export const derive = (ikm, salt) => hkdf(sha256, ikm, salt, 'app', 32);
export const nonce = () => randomBytes(12);
export const seal = (k, n, d) => gcm(k, n).encrypt(d);
export const sealAlt = (k, n, d) => chacha20poly1305(k, n).encrypt(d);
export const shared = (priv, pub) => x25519.getSharedSecret(priv, pub);
