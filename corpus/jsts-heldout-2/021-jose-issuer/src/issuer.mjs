import * as jose from 'jose';

const ALG = 'ES384';

export const rotate = () => jose.generateKeyPair(ALG);

export const mint = (claims, key) =>
  new jose.SignJWT(claims).setProtectedHeader({ alg: ALG, kid: 'k1' }).sign(key);

export const loadPartnerKey = (pem) => jose.importSPKI(pem, 'RS256');

export const mintFor = (claims, key, alg) => new jose.SignJWT(claims).setProtectedHeader({ alg }).sign(key);
