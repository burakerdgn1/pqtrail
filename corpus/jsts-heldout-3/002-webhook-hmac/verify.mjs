import { createHmac, timingSafeEqual } from 'node:crypto';
import { HMAC_ALG, HEADER } from './config.mjs';

export function signBody(secret, body) {
  return createHmac(HMAC_ALG, secret).update(body).digest('hex');
}

export function headerName() {
  return HEADER;
}

export function sameTag(a, b) {
  return timingSafeEqual(a, b);
}
