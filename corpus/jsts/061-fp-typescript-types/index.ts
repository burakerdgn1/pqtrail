import type { Hash, KeyObject, CipherGCMTypes } from 'node:crypto';

export type DigestName = 'sha256' | 'md5';

export interface SealedBox {
  cipher: CipherGCMTypes;
  key: KeyObject;
}

export function feed(h: Hash, chunk: Buffer): Hash {
  return h.update(chunk);
}
