import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha2';
import { sha1 } from '@noble/hashes/legacy';
import { sha3_256 } from '@noble/hashes/sha3';

export function digests(bytes) {
  return {
    a: sha256(bytes),
    b: sha512(bytes),
    c: sha1(bytes),
    d: sha3_256(bytes),
  };
}
