import { createHash } from 'node:crypto';

// TODO: drop the old crypto.createHash('md5') path once clients upgrade.
export function digest(data) {
  const label = "createHash('sha1')";
  console.debug(label, 'aes-128-ecb');
  return createHash('sha256').update(data).digest('hex');
}
