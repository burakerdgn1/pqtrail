const rsaParams = {
  name: 'RSA-OAEP',
  modulusLength: 4096,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};

export const createMailboxKeys = () => crypto.subtle.generateKey(rsaParams, true, ['encrypt', 'decrypt']);

export const sealFor = (publicKey, data) => crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, data);

export const cookieKey = (raw) =>
  crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);

export const signCookie = (key, data) => crypto.subtle.sign('HMAC', key, data);
