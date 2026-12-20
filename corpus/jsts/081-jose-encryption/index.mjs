import { CompactEncrypt, EncryptJWT, compactDecrypt, generateKeyPair, jwtDecrypt } from 'jose';

const HEADER = { alg: 'dir', enc: 'A256GCM' };

export const session = (claims, key) => new EncryptJWT(claims)
  .setIssuedAt()
  .setProtectedHeader(HEADER)
  .encrypt(key);

export const wrap = (data, key) =>
  new CompactEncrypt(data).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A128GCM' }).encrypt(key);

export const open = (token, key) =>
  jwtDecrypt(token, key, { keyManagementAlgorithms: ['dir'], contentEncryptionAlgorithms: ['A256GCM'] });

export const openAny = (jwe, key) => compactDecrypt(jwe, key);

export const keys = () => generateKeyPair('EdDSA', { crv: 'Ed25519' });
