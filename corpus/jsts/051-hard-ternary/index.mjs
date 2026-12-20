import { createHash } from 'node:crypto';

export function digest(data, fast) {
  const alg = fast ? 'sha1' : 'sha256';
  return createHash(alg).update(data).digest('hex');
}

export const tag = (d, legacy) => createHash(legacy ? 'md5' : 'sha512').update(d).digest();
