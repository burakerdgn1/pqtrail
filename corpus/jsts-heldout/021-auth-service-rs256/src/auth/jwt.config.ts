import type { SignOptions, VerifyOptions } from 'jsonwebtoken';

export const ACCESS_TOKEN_OPTIONS: SignOptions = {
  algorithm: 'RS256',
  expiresIn: '15m',
  issuer: 'https://auth.invalid',
};

export const ACCEPTED_ALGORITHMS = ['RS256', 'PS256'] as const;

export const VERIFY_OPTIONS: VerifyOptions = {
  algorithms: [...ACCEPTED_ALGORITHMS],
  issuer: 'https://auth.invalid',
};
