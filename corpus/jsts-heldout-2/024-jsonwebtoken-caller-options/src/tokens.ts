import { sign, verify, SignOptions } from 'jsonwebtoken';
import { ALLOWED } from './allowed';

export function signWithOptions(payload: object, key: string, options: SignOptions) {
  return sign(payload, key, options);
}

export function check(token: string, key: string) {
  return verify(token, key, { algorithms: ALLOWED });
}

export function signFromEnv(payload: object, key: string) {
  return sign(payload, key, { algorithm: process.env.JWT_ALG as SignOptions['algorithm'] });
}
