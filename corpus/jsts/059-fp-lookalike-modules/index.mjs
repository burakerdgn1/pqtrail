import { sha256 } from './hash-utils.mjs';
import jwt from './jwt-lite.mjs';

export const cacheKey = (s) => sha256(s);
export const debugToken = (p) => jwt.sign(p, null, { algorithm: 'HS256' });
