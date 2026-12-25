async function deviceKey() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify']
  );
}

async function signChallenge(key, data) {
  return crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, key, data);
}

async function stretch(base, salt) {
  return crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    base,
    256
  );
}

export { deviceKey, signChallenge, stretch };
