import { scrypt, scryptSync } from 'node:crypto';

export function slowHash(pw, salt, cb) {
  scrypt(pw, salt, 64, { N: 16384 }, cb);
}

export const fastKey = (pw, salt) => scryptSync(pw, salt, 32);
