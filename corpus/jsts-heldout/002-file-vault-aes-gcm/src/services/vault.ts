import * as crypto from 'crypto';
import { promises as fs } from 'fs';
import path from 'path';
import { MAX_FILE_BYTES, STORAGE_ROOT, VAULT_CRYPTO } from '../config';

const { cipher: CIPHER, ivLength, saltLength, keyLength, tagLength } = VAULT_CRYPTO;

export class VaultError extends Error {}

export async function seal(name: string, plaintext: Buffer, passphrase: string): Promise<void> {
  if (plaintext.length > MAX_FILE_BYTES) {
    throw new VaultError(`file too large: ${plaintext.length}`);
  }
  const salt = crypto.randomBytes(saltLength);
  const iv = crypto.randomBytes(ivLength);
  const key = crypto.scryptSync(passphrase, salt, keyLength, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  const cipher = crypto.createCipheriv(CIPHER, key, iv, { authTagLength: tagLength });
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  await fs.writeFile(path.join(STORAGE_ROOT, name), Buffer.concat([salt, iv, cipher.getAuthTag(), body]));
}

export async function open(name: string, passphrase: string): Promise<Buffer> {
  const blob = await fs.readFile(path.join(STORAGE_ROOT, name));
  let cursor = 0;
  const take = (n: number) => blob.subarray(cursor, (cursor += n));
  const salt = take(saltLength);
  const iv = take(ivLength);
  const tag = take(tagLength);
  const key = crypto.scryptSync(passphrase, salt, keyLength, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  const decipher = crypto.createDecipheriv(CIPHER, key, iv, { authTagLength: tagLength });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(blob.subarray(cursor)), decipher.final()]);
}
