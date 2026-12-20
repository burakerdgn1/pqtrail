export async function demo(message) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const sig = await crypto.subtle.sign('Ed25519', privateKey, message);
  return crypto.subtle.verify({ name: 'Ed25519' }, publicKey, sig, message);
}
