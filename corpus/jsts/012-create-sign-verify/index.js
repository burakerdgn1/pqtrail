const crypto = require('crypto');

function signLicense(privateKeyPem, data) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(data);
  return signer.sign(privateKeyPem, 'base64');
}

function verifyLicense(publicKeyPem, data, sig) {
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(data);
  return verifier.verify(publicKeyPem, sig, 'base64');
}

function signAny(keyPem, data) {
  // 'SHA256' alone: RSA or ECDSA depends on the key, so this is unresolved.
  return crypto.createSign('SHA256').update(data).sign(keyPem);
}

module.exports = { signLicense, verifyLicense, signAny };
