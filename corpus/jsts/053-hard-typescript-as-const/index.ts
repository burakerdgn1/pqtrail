import { createHash, generateKeyPairSync, type KeyObject } from 'node:crypto';

const CONFIG = {
  hash: 'sha256',
  curve: 'P-256',
} as const;

const STRONG: string = 'sha512';

export function fingerprint(data: Buffer): string {
  return createHash(CONFIG.hash).update(data).digest('hex');
}

export function strongFingerprint(data: Buffer): string {
  return createHash(STRONG).update(data).digest('hex');
}

export function deviceKey(): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync('ec', { namedCurve: CONFIG.curve });
}
