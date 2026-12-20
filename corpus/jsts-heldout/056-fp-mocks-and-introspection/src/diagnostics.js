import { constants, getCiphers, getCurves, getHashes, randomInt, randomUUID } from 'node:crypto';

export function report() {
  const hashes = getHashes();
  return {
    id: randomUUID(),
    sample: randomInt(100),
    md5Available: hashes.includes('md5'),
    gcm: getCiphers().filter((name) => name.endsWith('-gcm')),
    curves: getCurves().length,
    pss: constants.RSA_PKCS1_PSS_PADDING,
  };
}
