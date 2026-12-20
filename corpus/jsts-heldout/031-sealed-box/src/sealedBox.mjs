import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { x25519 } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { randomBytes } from 'node:crypto';

const NONCE = 12;

const boxKey = (mine, theirs) => sha512(x25519.getSharedSecret(mine, theirs)).subarray(0, 32);

export function seal(recipient, message) {
  const ephemeral = new Uint8Array(randomBytes(32));
  const nonce = new Uint8Array(randomBytes(NONCE));
  const body = chacha20poly1305(boxKey(ephemeral, recipient), nonce).encrypt(message);
  return { epk: x25519.getPublicKey(ephemeral), nonce, body };
}

export function unseal(privateKey, { epk, nonce, body }) {
  const aead = chacha20poly1305(boxKey(privateKey, epk), nonce);
  return aead.decrypt(body);
}
