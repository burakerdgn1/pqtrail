export async function identityKeys() {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

export const signMessage = (key, bytes) => crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, bytes);

export const verifyMessage = (key, sig, bytes) => crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, bytes);

export const importPeer = (jwk) => crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
