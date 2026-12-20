import { createHash, createHmac } from 'node:crypto';

export type DigestScheme = 'MD5' | 'SHA' | 'SHA-256' | 'SHA-512';

export function digestHeader(scheme: DigestScheme, body: Buffer): string {
  switch (scheme) {
    case 'MD5':
      return `MD5=${createHash('md5').update(body).digest('base64')}`;
    case 'SHA':
      return `SHA=${createHash('sha1').update(body).digest('base64')}`;
    case 'SHA-256':
      return `SHA-256=${createHash('sha256').update(body).digest('base64')}`;
    case 'SHA-512':
      return `SHA-512=${createHash('sha512').update(body).digest('base64')}`;
    default: {
      const exhaustive: never = scheme;
      throw new Error(`unsupported digest ${exhaustive}`);
    }
  }
}

export const signBody = (body: Buffer, key: Buffer, strong: boolean) =>
  (strong ? createHmac('sha512', key) : createHmac('sha256', key)).update(body).digest();
