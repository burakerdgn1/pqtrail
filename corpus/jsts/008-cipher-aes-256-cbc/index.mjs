import { createCipheriv } from 'node:crypto';

export function encryptRecord(key, iv, json) {
  const c = createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([c.update(JSON.stringify(json)), c.final()]);
}
