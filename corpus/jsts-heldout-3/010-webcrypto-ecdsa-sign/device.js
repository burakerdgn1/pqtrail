export async function deviceKeys() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
}

export async function attest(key, data) {
  return crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data);
}
