const KDF = { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000 };
const TARGET = { name: 'AES-GCM', length: 256 };

export async function vaultKey(password: string, salt: Uint8Array) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ ...KDF, salt }, material, TARGET, false, ['encrypt', 'decrypt']);
}

export async function open(key: CryptoKey, iv: Uint8Array, box: ArrayBuffer) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, box);
}
