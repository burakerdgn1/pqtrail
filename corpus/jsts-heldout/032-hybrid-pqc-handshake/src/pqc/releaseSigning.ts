import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

export const releaseKeys = (seed: Uint8Array) => ml_dsa65.keygen(seed);

export const signRelease = (secretKey: Uint8Array, manifest: Uint8Array) => ml_dsa65.sign(secretKey, manifest);
