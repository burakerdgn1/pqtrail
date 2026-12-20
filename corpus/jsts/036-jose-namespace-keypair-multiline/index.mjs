import * as jose from 'jose';

export async function mint() {
  const { privateKey } = await jose.generateKeyPair('ES384');
  const edKeys = await jose.generateKeyPair('EdDSA');
  const jwt = await new jose.SignJWT({ scope: 'admin' })
    .setProtectedHeader({ alg: 'ES384' })
    .setIssuedAt()
    .sign(privateKey);
  return { jwt, edKeys };
}
