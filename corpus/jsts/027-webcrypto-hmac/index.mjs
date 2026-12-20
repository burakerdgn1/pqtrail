import { webcrypto } from 'node:crypto';

export async function tag(secret, data) {
  const key = await webcrypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return webcrypto.subtle.sign('HMAC', key, data);
}
