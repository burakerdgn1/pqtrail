const subtle = globalThis.crypto.subtle;

export async function wrapSecret(secret) {
  const { publicKey, privateKey } = await subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
  const ct = await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, secret);
  return subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, ct);
}
