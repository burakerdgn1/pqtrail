'use strict';

const crypto = require('crypto');

const ALG = 'aes-256-gcm';

function seal(key, plain) {
  const iv = Buffer.alloc(12);
  crypto.randomFillSync(iv);
  const cipher = crypto.createCipheriv(ALG, key, iv);
  const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
  return { iv, enc, tag: cipher.getAuthTag() };
}

function open(key, iv, enc, tag) {
  const decipher = crypto.createDecipheriv(ALG, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]);
}

module.exports = { seal, open };
