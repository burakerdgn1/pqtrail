const crypto = require('crypto');

function signJwt(privateKeyPem, payload) {
  const signer = crypto.createSign('RSA-SHA1');
  signer.update(payload);
  signer.end();
  return signer.sign(privateKeyPem);
}

module.exports = { signJwt };
