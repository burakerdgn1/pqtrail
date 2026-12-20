const crypto = require('crypto');

function seal(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-128-gcm', key, iv);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { body, tag: cipher.getAuthTag() };
}

function open(key, iv, body, tag) {
  const decipher = crypto.createDecipheriv('aes-128-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

module.exports = { seal, open };
