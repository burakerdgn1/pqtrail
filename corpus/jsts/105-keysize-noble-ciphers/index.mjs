import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';

const long = randomBytes(32);
const short = new Uint8Array(16);

export const a = (n, d) => gcm(long, n).encrypt(d);
export const b = (n, d) => gcm(short, n).encrypt(d);
export const c = (k, n, d) => gcm(k, n).encrypt(d);
