const { webcrypto } = require('node:crypto');

async function encryptCbc(rawKey, iv, data) {
  const key = await webcrypto.subtle.importKey('raw', rawKey, 'AES-CBC', false, ['encrypt']);
  return webcrypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data);
}

module.exports = { encryptCbc };
