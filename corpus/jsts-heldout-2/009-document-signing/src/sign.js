'use strict';
const crypto = require('crypto');

function signInvoice(pem, xml) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(xml);
  return signer.sign(pem, 'base64');
}

function verifyOldInvoice(pem, xml, sig) {
  const v = crypto.createVerify('sha1WithRSAEncryption');
  v.update(xml);
  return v.verify(pem, sig, 'base64');
}

function signManifest(key, manifest) {
  return crypto.createSign('SHA256').update(manifest).sign(key, 'hex');
}

function signRelease(key, bytes) {
  return crypto.sign(null, bytes, key);
}

function signLocal(bytes) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  return crypto.sign(null, bytes, privateKey);
}

module.exports = { signInvoice, verifyOldInvoice, signManifest, signRelease, signLocal };
