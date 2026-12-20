import { gcm } from '@noble/ciphers/aes';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';

export const sealRecord = (key: Uint8Array, nonce: Uint8Array) => xchacha20poly1305(key, nonce);

export const sealFrame = (key: Uint8Array, nonce: Uint8Array) => gcm(key, nonce);
