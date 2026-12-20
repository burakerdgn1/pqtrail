import { SignJWT, jwtVerify } from 'jose';

const HEADER = { alg: 'HS512', typ: 'JWT' } as const;

export async function issue(sub: string, secret: Uint8Array) {
  return new SignJWT({ sub }).setProtectedHeader(HEADER).setExpirationTime('1h').sign(secret);
}

export async function read(token: string, secret: Uint8Array) {
  const { payload } = await jwtVerify(token, secret, { algorithms: ['HS512', 'HS256'] });
  return payload;
}

export async function peek(token: string, secret: Uint8Array) {
  return jwtVerify(token, secret);
}
