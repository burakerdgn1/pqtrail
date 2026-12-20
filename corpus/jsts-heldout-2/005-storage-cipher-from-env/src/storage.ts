import crypto from 'crypto';
import { settings } from './settings';

export function encryptStream(key: Buffer, iv: Buffer) {
  return crypto.createCipheriv(settings.cipher, key, iv);
}

export function decryptStream(key: Buffer, iv: Buffer) {
  return crypto.createDecipheriv(process.env.STORAGE_CIPHER as string, key, iv);
}

export function fingerprint(data: Buffer): string {
  const algorithm = settings.fips ? 'sha256' : 'md5';
  return crypto.createHash(algorithm).update(data).digest('hex');
}
