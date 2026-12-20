import * as nc from 'node:crypto';
import { PARTNERS } from './ciphers.mjs';

export const forBank = (key, iv) => nc.createCipheriv(PARTNERS.bank, key, iv);

export const forTerminal = (key) => nc.createCipheriv(PARTNERS.terminal, key, null);

export const fromArchive = (key, iv) => nc.createDecipheriv(PARTNERS['archive'], key, iv);

export function lookupToken(key, value) {
  const c = nc.createCipheriv('AES-128-ECB', key, null);
  return Buffer.concat([c.update(value), c.final()]).toString('base64');
}
