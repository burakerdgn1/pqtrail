import { NOTE_CRYPTO } from './config.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function keyFromPassphrase(passphrase, salt) {
  const base = await window.crypto.subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return window.crypto.subtle.deriveKey(
    { ...NOTE_CRYPTO.kdf, salt },
    base,
    NOTE_CRYPTO.cipher,
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptNote(text, passphrase) {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(NOTE_CRYPTO.ivBytes));
  const key = await keyFromPassphrase(passphrase, salt);
  const body = await window.crypto.subtle.encrypt({ name: NOTE_CRYPTO.cipher.name, iv }, key, encoder.encode(text));
  return { salt, iv, body: new Uint8Array(body) };
}

export async function decryptNote({ salt, iv, body }, passphrase) {
  const key = await keyFromPassphrase(passphrase, salt);
  return decoder.decode(await window.crypto.subtle.decrypt({ name: NOTE_CRYPTO.cipher.name, iv }, key, body));
}
