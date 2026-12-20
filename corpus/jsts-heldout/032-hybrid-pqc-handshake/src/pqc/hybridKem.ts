import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';

export interface HybridPublicKey {
  classical: Uint8Array;
  pq: Uint8Array;
}

const combine = (a: Uint8Array, b: Uint8Array) =>
  hkdf(sha256, Uint8Array.from([...b, ...a]), undefined, 'X25519MLKEM768', 32);

export function encapsulate(peer: HybridPublicKey, ephemeral: Uint8Array) {
  const classical = x25519.getSharedSecret(ephemeral, peer.classical);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(peer.pq);
  return { cipherText, epk: x25519.getPublicKey(ephemeral), key: combine(classical, sharedSecret) };
}

export function decapsulate(secret: { classical: Uint8Array; pq: Uint8Array }, epk: Uint8Array, cipherText: Uint8Array) {
  const pq = ml_kem768.decapsulate(cipherText, secret.pq);
  return combine(x25519.getSharedSecret(secret.classical, epk), pq);
}
