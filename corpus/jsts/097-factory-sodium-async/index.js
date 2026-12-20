const { getSodium } = require('./sodium');

async function seal(message, nonce, key) {
  const sodium = await getSodium();
  return sodium.crypto_secretbox_easy(message, nonce, key);
}

async function sign(message, privateKey) {
  const lib = await getSodium();
  return lib.crypto_sign_detached(message, privateKey);
}

module.exports = { seal, sign };
