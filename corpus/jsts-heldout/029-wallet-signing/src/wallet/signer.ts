import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';
import type { UnsignedTransaction } from './transaction';
import { serialize } from './transaction';

export interface Signer {
  readonly address: string;
  signTransaction(tx: UnsignedTransaction): string;
}

const doubleSha = (data: Uint8Array): Uint8Array => sha256(sha256(data));

export function createSigner(privateKey: Uint8Array): Signer {
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return {
    address: bytesToHex(doubleSha(publicKey).slice(-20)),
    signTransaction(tx) {
      const digest = doubleSha(serialize(tx));
      const signature = secp256k1.sign(digest, privateKey, { lowS: true });
      return bytesToHex(concatBytes(signature.toCompactRawBytes(), publicKey));
    },
  };
}

export const verifyTransaction = (tx: UnsignedTransaction, signature: string, publicKey: string): boolean =>
  secp256k1.verify(signature, doubleSha(serialize(tx)), publicKey);
