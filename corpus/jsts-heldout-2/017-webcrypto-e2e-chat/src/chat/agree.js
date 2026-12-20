const CURVE = 'P-384';

export async function newAgreementKeys() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: CURVE }, false, ['deriveBits']);
}

export async function sharedBits(mine, theirs) {
  return crypto.subtle.deriveBits({ name: 'ECDH', public: theirs }, mine.privateKey, 384);
}

export async function expand(base, salt, info) {
  return crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-384', salt, info }, base, 256);
}
