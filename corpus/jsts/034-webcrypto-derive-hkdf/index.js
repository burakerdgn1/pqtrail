const { subtle } = globalThis.crypto;

async function macKey(ikm, salt, info) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
}

module.exports = { macKey };
