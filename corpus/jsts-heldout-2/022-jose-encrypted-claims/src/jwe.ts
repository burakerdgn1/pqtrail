import { EncryptJWT, jwtDecrypt } from 'jose';

export function encryptClaims(claims: Record<string, unknown>, publicKey: CryptoKey) {
  return new EncryptJWT(claims).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

export function decryptClaims(jwe: string, privateKey: CryptoKey) {
  return jwtDecrypt(jwe, privateKey, {
    keyManagementAlgorithms: ['RSA-OAEP-256'],
    contentEncryptionAlgorithms: ['A256GCM'],
  });
}
