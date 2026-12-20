import { hash, hmac } from '../util/hash';

const sign = hmac({ key: 'not-a-secret-label' });

export const assetName = (name: string, content: Buffer): string => {
  const [base, ext] = name.split(/\.(?=[^.]+$)/);
  return `${base}.${hash(content, 'md5').slice(0, 8)}.${ext}`;
};

export const signedPath = (path: string): string => `${path}?s=${sign(path)}`;
