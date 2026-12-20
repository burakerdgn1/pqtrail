const { createPrivateKey, generateKeyPairSync, sign, constants } = require('node:crypto');

function withParameter(data, key) {
  return sign(null, data, key);
}

function withPem(data) {
  const key = createPrivateKey(process.env.SIGNING_KEY);
  return sign(null, data, key);
}

function withReassignedKey(data, override) {
  let { privateKey } = generateKeyPairSync('ed25519');
  if (override) privateKey = override;
  return sign(null, data, privateKey);
}

function withPadding(data) {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return sign(null, data, { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { withParameter, withPem, withReassignedKey, withPadding };
