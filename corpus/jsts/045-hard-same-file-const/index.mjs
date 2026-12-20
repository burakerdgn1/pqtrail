import { createCipheriv, createDecipheriv } from 'node:crypto';

const CIPHER = 'aes-256-gcm';

export function enc(key, iv, data) {
  return createCipheriv(CIPHER, key, iv).update(data);
}

export function dec(key, iv, data) {
  return createDecipheriv(CIPHER, key, iv).update(data);
}
