'use strict';

const crypto = require('node:crypto');

function makeRsa() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function makeEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function signRelease(privateKey, payload) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(payload);
  return signer.sign(privateKey);
}

function checkRelease(publicKey, payload, sig) {
  const verifier = crypto.createVerify('sha256WithRSAEncryption');
  verifier.update(payload);
  return verifier.verify(publicKey, sig);
}

module.exports = { makeRsa, makeEc, signRelease, checkRelease };
