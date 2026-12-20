const crypto = require('node:crypto');

function makeRsaPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function makeEcPair() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
}

function nonce() {
  return crypto.randomBytes(16);
}

module.exports = { makeRsaPair, makeEcPair, nonce };
