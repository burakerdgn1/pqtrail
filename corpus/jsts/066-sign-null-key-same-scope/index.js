const crypto = require('node:crypto');

function selfTestEd25519(data) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const sig = crypto.sign(null, data, privateKey);
  return crypto.verify(null, data, publicKey, sig);
}

function selfTestEc(data) {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return crypto.sign(null, data, pair.privateKey);
}

function selfTestRsa(data) {
  const { privateKey: key } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return crypto.sign(null, data, { key });
}

module.exports = { selfTestEd25519, selfTestEc, selfTestRsa };
