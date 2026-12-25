import { SignJWT, jwtVerify } from 'jose';

async function issue(payload, key) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'ES384' })
    .setIssuedAt()
    .sign(key);
}

async function accept(token, key) {
  return jwtVerify(token, key, { algorithms: ['ES384', 'ES256'] });
}

export { issue, accept };
