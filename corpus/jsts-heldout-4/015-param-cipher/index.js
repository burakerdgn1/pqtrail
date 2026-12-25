'use strict';

const crypto = require('node:crypto');

function encrypt(alg, key, iv, data) {
  const cipher = crypto.createCipheriv(alg, key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function encryptGcm(key, iv, data) {
  return encrypt('aes-256-gcm', key, iv, data);
}

function checksum(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

module.exports = { encrypt, encryptGcm, checksum };
