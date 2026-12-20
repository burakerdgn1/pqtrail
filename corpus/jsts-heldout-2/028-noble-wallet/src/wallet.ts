import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { sha256 as h256 } from '@noble/hashes/sha256';

export function address(publicKey: Uint8Array) {
  return keccak_256(publicKey.slice(1)).slice(-20);
}

export function signTx(tx: Uint8Array, privateKey: Uint8Array) {
  const digest = h256(tx);
  return secp256k1.sign(digest, privateKey);
}
