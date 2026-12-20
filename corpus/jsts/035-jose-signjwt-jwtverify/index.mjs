import { SignJWT, jwtVerify } from 'jose';

export async function issue(secret) {
  return new SignJWT({ sub: 'user-1' }).setProtectedHeader({ alg: 'HS256' }).sign(secret);
}

export async function check(token, publicKey) {
  return jwtVerify(token, publicKey, { algorithms: ['ES256', 'EdDSA'] });
}
