import crypto, { constants } from 'node:crypto';

export function wrapDataKey(publicKeyPem: string, dataKey: Buffer) {
  return crypto.publicEncrypt({ key: publicKeyPem, padding: constants.RSA_PKCS1_OAEP_PADDING }, dataKey);
}

export function unwrapLegacy(privateKeyPem: string, wrapped: Buffer) {
  return crypto.privateDecrypt({ key: privateKeyPem, padding: constants.RSA_PKCS1_PADDING }, wrapped);
}

export function wrapDefault(publicKeyPem: string, dataKey: Buffer) {
  return crypto.publicEncrypt(publicKeyPem, dataKey);
}
