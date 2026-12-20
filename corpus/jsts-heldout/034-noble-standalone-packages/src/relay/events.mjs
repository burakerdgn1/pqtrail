import * as ed from '@noble/ed25519';
import * as secp from '@noble/secp256k1';

export async function signEvent(event, { scheme, secretKey }) {
  const message = new TextEncoder().encode(JSON.stringify([0, event.pubkey, event.kind, event.content]));
  if (scheme === 'ed25519') {
    return ed.signAsync(message, secretKey);
  }
  return (await secp.signAsync(message.slice(0, 32), secretKey)).toCompactRawBytes();
}

export const verifyEvent = (signature, message, publicKey) => ed.verifyAsync(signature, message, publicKey);
