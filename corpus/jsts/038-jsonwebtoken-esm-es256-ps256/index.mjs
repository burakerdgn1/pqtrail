import jwt from 'jsonwebtoken';

export const edge = (p, k) => jwt.sign(p, k, { algorithm: 'ES256' });
export const pss = (p, k) => jwt.sign(p, k, { algorithm: 'PS256', expiresIn: 60 });

// No algorithms option: the accepted algorithm depends on the key, so unresolved.
export const lax = (token, key) => jwt.verify(token, key);
