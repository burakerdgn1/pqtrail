const { subtle } = require('crypto').webcrypto;

async function signReceipt(pkcs8Der, data) {
  const key = await subtle.importKey('pkcs8', pkcs8Der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  return subtle.sign('RSASSA-PKCS1-v1_5', key, data);
}

module.exports = { signReceipt };
