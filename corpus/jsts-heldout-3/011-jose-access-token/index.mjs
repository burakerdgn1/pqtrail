import { SignJWT, jwtVerify } from 'jose';

export async function issueAccess(secret, sub) {
  return new SignJWT({ sub })
    .setProtectedHeader({ alg: 'ES256' })
    .sign(secret);
}

export async function acceptAccess(token, publicKey) {
  return jwtVerify(token, publicKey, { algorithms: ['ES256'] });
}
