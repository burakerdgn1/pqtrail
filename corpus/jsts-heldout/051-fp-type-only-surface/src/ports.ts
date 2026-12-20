import type { createHash, Cipher, KeyObject } from 'node:crypto';
import type * as jose from 'jose';
import type { SignOptions } from 'jsonwebtoken';

export type HashFactory = typeof createHash;
export type TokenHeader = Parameters<jose.SignJWT['setProtectedHeader']>[0];

export interface CryptoPort {
  createHash(algorithm: 'sha256' | 'md5'): ReturnType<HashFactory>;
  createCipheriv(algorithm: 'aes-256-gcm', key: KeyObject, iv: Uint8Array): Cipher;
  sign(payload: object, options: SignOptions & { algorithm: 'RS256' }): string;
}

export declare function randomBytes(size: number): Uint8Array;

export abstract class TokenIssuer {
  protected abstract readonly algorithm: 'HS256' | 'ES256';
  protected constructor(protected readonly port: CryptoPort) {}
  abstract issue(subject: string): string;
}
