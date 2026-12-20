import CryptoJS from 'crypto-js';

const KEY = CryptoJS.enc.Hex.parse(process.env.APP_KEY_HEX);

export const md5Id = (s) => CryptoJS.MD5(s).toString();

export const signRequest = (body, secret) => CryptoJS.HmacSHA256(body, secret);

export function encrypt(text) {
  const iv = CryptoJS.lib.WordArray.random(16);
  return CryptoJS.AES.encrypt(text, KEY, { iv });
}

export const lookup = (text) => CryptoJS.AES.encrypt(text, KEY, { mode: CryptoJS.mode.ECB });

export const stretch = (pin, salt) => CryptoJS.PBKDF2(pin, salt, { keySize: 8, hasher: CryptoJS.algo.SHA256 });

export const stretchOld = (pin, salt) => CryptoJS.PBKDF2(pin, salt, { keySize: 4 });
