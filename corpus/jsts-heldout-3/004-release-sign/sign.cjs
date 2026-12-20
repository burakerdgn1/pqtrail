const crypto = require('crypto');
const { SIGN_ALG } = require('./algs.cjs');

function signRelease(privateKey, blob) {
  const signer = crypto.createSign(SIGN_ALG);
  signer.update(blob);
  return signer.sign(privateKey, 'base64');
}

function verifyRelease(publicKey, blob, sig) {
  const verifier = crypto.createVerify(SIGN_ALG);
  verifier.update(blob);
  return verifier.verify(publicKey, sig, 'base64');
}

module.exports = { signRelease, verifyRelease };
