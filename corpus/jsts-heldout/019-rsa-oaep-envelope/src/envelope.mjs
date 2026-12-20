import { subtle, getRandomValues } from 'node:crypto';

const WRAP = { name: 'RSA-OAEP', hash: 'SHA-256' };
const CONTENT = { name: 'AES-CBC', length: 256 };

export const newRecipient = () =>
  subtle.generateKey(
    { ...WRAP, modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ['encrypt', 'decrypt'],
  );

export async function sealFor(publicKey, data) {
  const contentKey = await subtle.generateKey(CONTENT, true, ['encrypt']);
  const iv = getRandomValues(new Uint8Array(16));
  const [body, rawKey] = await Promise.all([
    subtle.encrypt({ name: CONTENT.name, iv }, contentKey, data),
    subtle.exportKey('raw', contentKey),
  ]);
  return { iv, body, wrapped: await subtle.encrypt(WRAP, publicKey, rawKey) };
}

export async function openWith(privateKey, { iv, body, wrapped }) {
  const rawKey = await subtle.decrypt(WRAP, privateKey, wrapped);
  const contentKey = await subtle.importKey('raw', rawKey, CONTENT.name, false, ['decrypt']);
  return subtle.decrypt({ name: CONTENT.name, iv }, contentKey, body);
}
