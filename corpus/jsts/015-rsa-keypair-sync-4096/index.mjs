import { generateKeyPairSync } from 'node:crypto';

export function makeCaKey() {
  return generateKeyPairSync('rsa', { modulusLength: 4096 });
}
