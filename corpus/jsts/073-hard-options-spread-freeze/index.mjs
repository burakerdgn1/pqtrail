import crypto from 'node:crypto';

const BASE = Object.freeze({ modulusLength: 2048, publicExponent: 0x10001 });
const STRONG = { ...BASE, modulusLength: 4096 };
const ALGS = Object.assign({}, { hash: 'md5' }, { hash: 'sha256' });

export const weak = () => crypto.generateKeyPairSync('rsa', { ...BASE, publicKeyEncoding: undefined });
export const strong = () => crypto.generateKeyPairSync('rsa', STRONG);
export const digest = (d) => crypto.createHash(ALGS.hash).update(d).digest();

export function custom(overrides, d) {
  const before = { hash: 'sha512', ...overrides };
  const after = { ...overrides, hash: 'sha512' };
  // `overrides` may replace the value in the first object, never in the second.
  return [crypto.createHash(before.hash).update(d), crypto.createHash(after.hash).update(d)];
}
