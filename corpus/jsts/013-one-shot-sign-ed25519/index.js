const { generateKeyPairSync, sign, verify } = require('node:crypto');

const { privateKey, publicKey } = generateKeyPairSync('ed25519');

function signMessage(msg) {
  return sign(null, Buffer.from(msg), privateKey);
}

function verifyMessage(msg, sig) {
  return verify(null, Buffer.from(msg), publicKey, sig);
}

module.exports = { signMessage, verifyMessage };
