const COSE_ES256 = -7;
const COSE_RS256 = -257;
const COSE_EDDSA = -8;

export interface Credential {
  coseAlg: number;
  spki: ArrayBuffer;
}

async function check(credential: Credential, signature: ArrayBuffer, signed: ArrayBuffer): Promise<boolean> {
  const { subtle } = globalThis.crypto;
  if (credential.coseAlg === COSE_ES256) {
    const key = await subtle.importKey('spki', credential.spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, signed);
  }
  if (credential.coseAlg === COSE_RS256) {
    const rsa = { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } };
    const key = await subtle.importKey('spki', credential.spki, rsa, false, ['verify']);
    return subtle.verify(rsa.name, key, signature, signed);
  }
  if (credential.coseAlg === COSE_EDDSA) {
    const key = await subtle.importKey('spki', credential.spki, 'Ed25519', false, ['verify']);
    return subtle.verify('Ed25519', key, signature, signed);
  }
  throw new Error(`unsupported COSE algorithm ${credential.coseAlg}`);
}

export async function verifyAssertion(
  credential: Credential,
  authenticatorData: Uint8Array,
  clientDataJSON: Uint8Array,
  signature: ArrayBuffer,
): Promise<boolean> {
  const clientHash = new Uint8Array(await crypto.subtle.digest({ name: 'SHA-256' }, clientDataJSON));
  const signed = new Uint8Array(authenticatorData.length + clientHash.length);
  signed.set(authenticatorData, 0);
  signed.set(clientHash, authenticatorData.length);
  return check(credential, signature, signed.buffer);
}
