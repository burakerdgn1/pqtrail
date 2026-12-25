'use strict';

const crypto = require('crypto');

function attest(message) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const sig = crypto.sign(null, message, privateKey);
  const ok = crypto.verify(null, message, publicKey, sig);
  return { sig, ok };
}

module.exports = { attest };
