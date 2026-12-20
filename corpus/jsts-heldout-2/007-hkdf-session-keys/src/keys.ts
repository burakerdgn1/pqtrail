import { hkdfSync, hkdf } from 'node:crypto';

const INFO = Buffer.from('session-v2');

export function sessionKey(secret: Buffer, salt: Buffer) {
  return hkdfSync('sha256', secret, salt, INFO, 32);
}

export function auditKey(secret: Buffer, salt: Buffer, done: (e: Error | null, k: ArrayBuffer) => void) {
  hkdf('sha384', secret, salt, 'audit', 48, done);
}

export function derive(digest: string, secret: Buffer, salt: Buffer) {
  return hkdfSync(digest, secret, salt, INFO, 32);
}
