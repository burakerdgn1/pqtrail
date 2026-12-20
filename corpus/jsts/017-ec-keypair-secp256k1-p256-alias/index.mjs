import { generateKeyPair } from 'node:crypto';

export function wallet(cb) {
  generateKeyPair('ec', { namedCurve: 'secp256k1' }, cb);
}

export function device(cb) {
  generateKeyPair('ec', { namedCurve: 'P-256' }, cb);
}
