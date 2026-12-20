import crypto from 'crypto';

const ALGS = {
  hash: 'sha512',
  hmac: 'sha256',
};

export const digest = (d) => crypto.createHash(ALGS.hash).update(d).digest();
export const mac = (k, d) => crypto.createHmac(ALGS['hmac'], k).update(d).digest();
