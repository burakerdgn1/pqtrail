import { createPublicKey, generateKeyPair, sign, verify } from 'node:crypto';

export function issue(data, done) {
  generateKeyPair('ec', { namedCurve: 'secp384r1' }, (err, publicKey, privateKey) => {
    if (err) return done(err);
    const sig = sign(null, data, privateKey);
    const check = createPublicKey(privateKey);
    return done(null, sig, verify(null, data, check, sig));
  });
}

export function verifyRelease(data, sig) {
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' };
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  return verify(null, data, key, sig);
}
