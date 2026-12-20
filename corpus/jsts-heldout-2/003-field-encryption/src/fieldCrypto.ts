import { createCipheriv, createDecipheriv, randomBytes } from 'crypto';

const KEY_BITS = 256;
const CIPHER = `aes-${KEY_BITS}-gcm` as const;

export function seal(key: Buffer, plain: string): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv(CIPHER, key, iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);
}

export function open(key: Buffer, box: Buffer): string {
  const decipher = createDecipheriv(CIPHER, key, box.subarray(0, 12));
  decipher.setAuthTag(box.subarray(12, 28));
  return decipher.update(box.subarray(28), undefined, 'utf8') + decipher.final('utf8');
}
