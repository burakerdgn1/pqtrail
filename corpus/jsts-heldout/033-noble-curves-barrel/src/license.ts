import { identityCurve, p256, p384 } from './curves';

export interface License {
  holder: string;
  seats: number;
  signature: string;
}

const bytes = ({ holder, seats }: Omit<License, 'signature'>) => new TextEncoder().encode(`${holder}\n${seats}`);

export function signLicense(secretKey: Uint8Array, data: Omit<License, 'signature'>): License {
  const signature = Buffer.from(identityCurve.sign(bytes(data), secretKey)).toString('hex');
  return { ...data, signature };
}

export function isGenuine(license: License, publicKey: string): boolean {
  return identityCurve.verify(license.signature, bytes(license), publicKey);
}

export const hsmVerify = (signature: Uint8Array, digest: Uint8Array, publicKey: Uint8Array) =>
  p384.verify(signature, digest, publicKey);

export const hsmAgree = (secretKey: Uint8Array, peer: Uint8Array) => p256.getSharedSecret(secretKey, peer);
