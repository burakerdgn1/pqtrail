const subtle = globalThis.crypto.subtle;
const HASH = 'SHA-256';

export async function checksum(buffer) {
  return subtle.digest(HASH, buffer);
}

export async function protect(buffer) {
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const data = await subtle.encrypt({ name: 'AES-GCM', iv }, key, buffer);
  return { key, iv, data };
}
