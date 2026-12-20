import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { pbkdf2Async } from '@noble/hashes/pbkdf2';
import { scrypt } from '@noble/hashes/scrypt';
import { sha256, sha512 } from '@noble/hashes/sha2';
import { sha3_256 as keccakFinal } from '@noble/hashes/sha3';
import { randomBytes, utf8ToBytes } from '@noble/hashes/utils';

export interface MasterKey {
  salt: Uint8Array;
  key: Uint8Array;
}

export async function deriveMaster(password: string, salt = randomBytes(16)): Promise<MasterKey> {
  const pre = await pbkdf2Async(sha512, password, salt, { c: 210_000, dkLen: 32 });
  return { salt, key: scrypt(pre, salt, { N: 2 ** 14, r: 8, p: 1, dkLen: 32 }) };
}

export function subkey(master: Uint8Array, purpose: string): Uint8Array {
  return hkdf(sha256, master, undefined, utf8ToBytes(purpose), 32);
}

export function commit(key: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
  const inner = hmac.create(sha256, key);
  for (const part of parts) inner.update(part);
  return keccakFinal.create().update(inner.digest()).digest();
}
