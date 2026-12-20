import * as crypto from 'node:crypto';
import util, { promisify } from 'node:util';
import { promisify as fake } from './fake-util.mjs';

const pbkdf2 = promisify(crypto.pbkdf2);
const scryptAsync = util.promisify(crypto.scrypt);
const generate = promisify(crypto.generateKeyPair);
const notCrypto = fake(crypto.pbkdf2);

export const derive = (p, s) => pbkdf2(p, s, 210000, 64, 'sha512');
export const stretch = async (p, s) => (await scryptAsync(p, s, 64)).toString('hex');
export const none = (p, s) => notCrypto(p, s, 1, 1, 'md5');

export async function signOnce(data) {
  const { privateKey } = await generate('ed25519');
  return crypto.sign(null, data, privateKey);
}
