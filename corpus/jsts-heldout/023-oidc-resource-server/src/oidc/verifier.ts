import { createRemoteJWKSet, jwtVerify, errors, type JWTPayload, type JWTVerifyOptions } from 'jose';
import { OIDC } from './constants';

const jwks = createRemoteJWKSet(new URL(OIDC.jwksPath, OIDC.issuer));

const baseOptions: JWTVerifyOptions = {
  issuer: OIDC.issuer,
  algorithms: [OIDC.signing.access],
  clockTolerance: 5,
};

export async function verifyAccessToken<T extends JWTPayload>(token: string, audience: string): Promise<T | null> {
  try {
    const { payload } = await jwtVerify<T>(token, jwks, { ...baseOptions, audience });
    return payload;
  } catch (err) {
    if (err instanceof errors.JWTExpired) return null;
    throw err;
  }
}

export const verifyLogoutToken = (token: string) =>
  jwtVerify(token, jwks, { issuer: OIDC.issuer, algorithms: [OIDC.signing.logout], typ: 'logout+jwt' });
