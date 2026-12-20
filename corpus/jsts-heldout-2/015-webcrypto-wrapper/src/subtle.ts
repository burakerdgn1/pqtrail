import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;

export function digestWith(algorithm: AlgorithmIdentifier, data: Uint8Array) {
  return subtle.digest(algorithm, data);
}

export function signWith(params: any, key: CryptoKey, data: Uint8Array) {
  return subtle.sign(params, key, data);
}

export function sha1Etag(data: Uint8Array) {
  return subtle.digest({ name: 'SHA-1' }, data);
}
