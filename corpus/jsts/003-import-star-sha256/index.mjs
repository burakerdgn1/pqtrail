import * as crypto from 'node:crypto';

export function fingerprint(buf) {
  return crypto.createHash('sha256').update(buf).digest('base64');
}
