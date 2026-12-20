import * as jwt from 'jsonwebtoken';
import { generateKeyPair } from 'node:crypto';
import { promisify } from 'node:util';

const generateKeyPairAsync = promisify(generateKeyPair);

export interface Tenant {
  id: string;
  signing: { algorithm: jwt.Algorithm; privateKey: string };
  keyBits: number;
}

const DEFAULTS: jwt.SignOptions = { algorithm: 'RS256', expiresIn: '1h' };

export const tenantToken = (tenant: Tenant, claims: object, overrides: jwt.SignOptions = {}): string =>
  jwt.sign(claims, tenant.signing.privateKey, { ...DEFAULTS, ...overrides });

export const tenantTokenExplicit = ({ signing }: Tenant, claims: object): string =>
  jwt.sign(claims, signing.privateKey, { algorithm: signing.algorithm });

export function rotateTenantKey(tenant: Tenant) {
  return generateKeyPairAsync('rsa', { modulusLength: tenant.keyBits });
}
