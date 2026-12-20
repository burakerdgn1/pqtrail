import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export interface FieldEncryptorOptions {
  algorithm?: 'aes-128-gcm' | 'aes-256-gcm';
  legacyBlindIndex?: boolean;
}

export class FieldEncryptor {
  private algorithm: NonNullable<FieldEncryptorOptions['algorithm']> = 'aes-256-gcm';
  private readonly indexDigest: string;

  constructor(private readonly key: Buffer, options: FieldEncryptorOptions = {}) {
    if (options.algorithm) {
      this.algorithm = options.algorithm;
    }
    this.indexDigest = options.legacyBlindIndex ? 'sha1' : 'sha256';
  }

  encrypt(value: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv(this.algorithm, this.key, iv);
    const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return [iv, cipher.getAuthTag(), body].map((b) => b.toString('base64')).join('.');
  }

  decrypt(token: string): string {
    const [iv, tag, body] = token.split('.').map((part) => Buffer.from(part, 'base64'));
    const decipher = createDecipheriv(this.algorithm, this.key, iv);
    decipher.setAuthTag(tag);
    return decipher.update(body, undefined, 'utf8') + decipher.final('utf8');
  }

  blindIndex(value: string): string {
    return createHash(this.indexDigest).update(this.key).update(value).digest('base64url');
  }
}
