import { constants, createPublicKey, privateDecrypt, publicEncrypt } from 'node:crypto';

const PADDING = constants.RSA_PKCS1_OAEP_PADDING;

export function wrap(pem: string, secret: Buffer): Buffer {
  return publicEncrypt({ key: pem, padding: PADDING, oaepHash: 'sha256' }, secret);
}

export function wrapDefault(pem: string, secret: Buffer): Buffer {
  return publicEncrypt(createPublicKey(pem), secret);
}

export function unwrap(pem: string, data: Buffer): Buffer {
  return privateDecrypt({ key: pem, passphrase: process.env.KEY_PASS }, data);
}
