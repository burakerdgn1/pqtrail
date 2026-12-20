import { ed25519, x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import { blake3 } from '@noble/hashes/blake3';

export function hello(identity, message) {
  return ed25519.sign(message, identity);
}

export function agree(myPrivate, theirPublic, salt) {
  const shared = x25519.getSharedSecret(myPrivate, theirPublic);
  return hkdf(sha512, shared, salt, 'chat', 64);
}

export const confirm = (key, transcript) => hmac(sha512, key, transcript);

export const chunkId = (chunk) => blake3(chunk);
