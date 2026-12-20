'use strict';

const crypto = require('node:crypto');

function asBuffer(data) {
  return Buffer.isBuffer(data) ? data : Buffer.from(data);
}

// TEST-ONLY helper. Callers generate a fresh RSA keypair; nothing is stored.
function generateTestKeyPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function signPayload(privateKey, data) {
  return crypto.sign('RSA-SHA256', asBuffer(data), privateKey);
}

function verifyPayload(publicKey, data, signature) {
  return crypto.verify('RSA-SHA256', asBuffer(data), publicKey, signature);
}

module.exports = { generateTestKeyPair, signPayload, verifyPayload };
