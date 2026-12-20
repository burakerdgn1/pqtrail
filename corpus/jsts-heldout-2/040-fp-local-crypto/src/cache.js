import { createHash, subtle } from './crypto.js';

export const cacheKey = (url) => createHash('md5').update(url).digest();

export const label = (data) => subtle.digest('SHA-256', data);
