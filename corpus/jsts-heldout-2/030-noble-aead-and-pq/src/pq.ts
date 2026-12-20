import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

export function encapsulate(publicKey: Uint8Array) {
  return ml_kem768.encapsulate(publicKey);
}

export function attest(secretKey: Uint8Array, doc: Uint8Array) {
  return ml_dsa65.sign(secretKey, doc);
}
