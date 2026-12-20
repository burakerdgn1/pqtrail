import { createHash, hash } from 'crypto';

export function checksum(data) {
  const h = createHash('sha512');
  h.update(data);
  return h.digest('hex');
}

export const quick = (data) => hash('sha512', data);
