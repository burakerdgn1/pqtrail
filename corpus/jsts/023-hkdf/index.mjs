import { hkdf, hkdfSync } from 'node:crypto';

export function sessionKeys(ikm, salt, info, cb) {
  hkdf('sha256', ikm, salt, info, 32, cb);
}

export const exporter = (ikm) => hkdfSync('sha512', ikm, '', 'exporter', 64);
