import { pbkdf2, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scryptCallback);
const pbkdf2Async = promisify(pbkdf2);

const PARAMS = Object.freeze({ N: 16384, r: 8, p: 5 });
const KEY_LENGTH = 64;

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await scryptAsync(password.normalize('NFKC'), salt, KEY_LENGTH, PARAMS);
  return ['scrypt', salt.toString('base64'), derived.toString('base64')].join('$');
}

export async function verifyPassword(password, stored) {
  const [scheme, saltB64, hashB64] = stored.split('$');
  const salt = Buffer.from(saltB64, 'base64');
  const expected = Buffer.from(hashB64, 'base64');
  const actual = scheme === 'scrypt'
    ? await scryptAsync(password.normalize('NFKC'), salt, expected.length, PARAMS)
    : await pbkdf2Async(password, salt, 120_000, expected.length, 'sha512');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
