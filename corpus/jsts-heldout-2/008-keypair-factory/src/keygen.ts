import { generateKeyPairSync, generateKeyPair } from 'crypto';

const RSA_OPTS = { modulusLength: 3072 };

export const issuerKeys = () => generateKeyPairSync('rsa', RSA_OPTS);

export const deviceKeys = () => generateKeyPairSync('ec', { namedCurve: 'secp384r1' });

export const walletKeys = () => generateKeyPairSync('ec', { namedCurve: 'secp256k1' });

export function sshKeys(done: (e: Error | null) => void) {
  generateKeyPair('ed25519', {}, done);
}

export const tunnelKeys = () => generateKeyPairSync('x25519');

export const tenantKeys = (bits: number) => generateKeyPairSync('rsa', { modulusLength: bits });

export const customKeys = (kind: any) => generateKeyPairSync(kind);
