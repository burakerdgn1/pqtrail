import load, { createToolbox } from './loader';

const { hashing } = createToolbox();

export async function seal(m: Uint8Array, n: Uint8Array, k: Uint8Array) {
  const s = await load();
  return s.crypto_secretbox_easy(m, n, k);
}

export const sum = (text: string) => hashing.SHA1(text).toString();
