import { ed25519 } from '@noble/curves/ed25519';
import { secp256k1 } from '@noble/curves/secp256k1';
import { p256 } from '@noble/curves/p256';

export function signAll(msg, msgHash, edPriv, kPriv, pPriv) {
  const a = ed25519.sign(msg, edPriv);
  const b = secp256k1.sign(msgHash, kPriv);
  const c = p256.sign(msgHash, pPriv);
  return { a, b, c };
}

export function check(sig, msgHash, pub) {
  return secp256k1.verify(sig, msgHash, pub);
}

// getPublicKey is derived from an existing key and is not counted.
export const edPublic = (priv) => ed25519.getPublicKey(priv);
