'use strict';

const sodium = require('libsodium-wrappers');

async function ready() {
  await sodium.ready;
}

function mac(msg, key) {
  return sodium.crypto_auth(msg, key);
}

function digest32(msg) {
  return sodium.crypto_generichash(32, msg);
}

function digest64(msg) {
  return sodium.crypto_generichash(64, msg);
}

function seal(msg, nonce, pk, sk) {
  return sodium.crypto_box_easy(msg, nonce, pk, sk);
}

module.exports = { ready, mac, digest32, digest64, seal };
