import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;

export type Identity = { agreement: webcrypto.CryptoKeyPair; signing: webcrypto.CryptoKeyPair };

export async function createIdentity(): Promise<Identity> {
  const [agreement, signing] = await Promise.all([
    subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']),
    subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']),
  ]);
  return { agreement, signing };
}
