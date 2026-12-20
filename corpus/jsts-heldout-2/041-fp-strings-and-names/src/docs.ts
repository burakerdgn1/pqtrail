// Upgrade note: replace crypto.createHash('md5') with createHash('sha256').
export const HELP = `Run jwt.sign(payload, key, { algorithm: 'RS256' }) to issue a token.`;

export const COLUMNS = ['md5', 'sha1', 'sha256', 'bcrypt', 'aes-256-gcm'];

export const BANNED = /createCipheriv\('rc4'/;

export function describe(algorithm: string) {
  return COLUMNS.includes(algorithm) ? `checksum (${algorithm})` : 'unknown';
}
