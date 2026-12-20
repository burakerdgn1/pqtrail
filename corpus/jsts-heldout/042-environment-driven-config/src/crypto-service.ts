import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import jwt, { type Algorithm } from 'jsonwebtoken';
import { env } from './env';

export class CryptoService {
  fingerprint(data: Buffer): string {
    return createHash(env.digest).update(data).digest('hex');
  }

  encrypt(data: Buffer, key: Buffer): Buffer {
    const iv = randomBytes(12);
    const cipher = createCipheriv(env.cipher, key, iv);
    return Buffer.concat([iv, cipher.update(data), cipher.final()]);
  }

  token(subject: string, secret: string): string {
    return jwt.sign({ sub: subject }, secret, { algorithm: env.jwtAlgorithm as Algorithm });
  }
}
