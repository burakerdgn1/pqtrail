import { BinaryToTextEncoding, createHash, createHmac } from 'crypto';

export type Digestible = string | Buffer;

export function hash<T extends Digestible>(value: T, algorithm = 'sha256', encoding: BinaryToTextEncoding = 'hex'): string {
  return createHash(algorithm).update(value).digest(encoding);
}

export const hmac = ({ key, algorithm = 'sha256' }: { key: string; algorithm?: string }) =>
  (value: Digestible): string => createHmac(algorithm, key).update(value).digest('hex');
