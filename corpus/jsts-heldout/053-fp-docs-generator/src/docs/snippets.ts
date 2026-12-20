/**
 * Renders the security page of the developer portal.
 *
 * @example
 * const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
 */
const FENCE = '```';

const snippet = (language: string, code: string) => `${FENCE}${language}\n${code.trim()}\n${FENCE}`;

// TODO: replace jwt.sign(payload, secret, { algorithm: 'HS256' }) below with the ES256 sample
export const signingSnippet = snippet('js', `
import { SignJWT } from 'jose';
const token = await new SignJWT({ sub }).setProtectedHeader({ alg: 'ES256' }).sign(key);
`);

/* Old sample, kept until v3:
const hash = bcrypt.hashSync(password, 10);
*/
export const passwordSnippet = snippet('js', `
const bcrypt = require('bcrypt');
bcrypt.hash(password, 12);
`);

const deprecated = /createCipher(iv)?\(\s*['"]des/;

export function page(samples: string[]): string {
  const visible = samples.filter((sample) => !deprecated.test(sample));
  return ['# Security', signingSnippet, passwordSnippet, ...visible].join('\n\n');
}
