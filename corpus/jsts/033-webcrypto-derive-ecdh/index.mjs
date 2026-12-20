export async function agree(peerPublicKey) {
  const mine = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveKey']);
  const shared = await crypto.subtle.deriveKey(
    { name: 'ECDH', public: peerPublicKey },
    mine.privateKey,
    { name: 'AES-GCM', length: 128 },
    false,
    ['encrypt'],
  );
  return { mine, shared };
}
