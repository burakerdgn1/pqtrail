import { createHash, createCipheriv, scryptSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const SUMS = ['sha256', 'sha512'];

export function writeChecksumFiles(file) {
  const content = readFileSync(file);
  for (const name of SUMS) {
    writeFileSync(`${file}.${name}`, `${createHash(name).update(content).digest('hex')}  ${file}\n`);
  }
}

export function encryptFor(client, content, passphrase, iv) {
  let algorithm = 'aes-256-cbc';
  let keyLength = 32;
  if (client.version < 3) {
    algorithm = 'aes-128-cbc';
    keyLength = 16;
  }
  const key = scryptSync(passphrase, client.id, keyLength);
  const cipher = createCipheriv(algorithm, key, iv);
  return Buffer.concat([cipher.update(content), cipher.final()]);
}
