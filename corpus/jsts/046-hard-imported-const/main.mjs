import { createHash, pbkdf2Sync } from 'node:crypto';
import { HASH_ALG, KDF_DIGEST } from './config.mjs';

export const digest = (d) => createHash(HASH_ALG).update(d).digest('hex');

export function stretch(pw, salt) {
  return pbkdf2Sync(pw, salt, 210000, 64, KDF_DIGEST);
}
