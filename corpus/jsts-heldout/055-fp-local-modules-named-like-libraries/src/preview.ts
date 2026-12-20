import { SignJWT, jwtVerify } from './jose';
import * as bcrypt from './bcrypt';

export function previewToken(subject: string): string {
  return new SignJWT({ subject }).setProtectedHeader({ alg: 'RS256' }).preview();
}

export const looksLikeToken = (value: string) => jwtVerify(value);
export const maskPassword = (password: string) => bcrypt.hash(password, 10);
export const sameLength = (a: string, b: string) => bcrypt.compare(a, b);
