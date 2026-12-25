'use strict';

const sodium = require('sodium-native');

function digest64(msg) {
  const out = Buffer.alloc(64);
  sodium.crypto_generichash(out, msg);
  return out;
}

function digest32(msg) {
  const out = Buffer.alloc(32);
  sodium.crypto_generichash(out, msg);
  return out;
}

function mac(msg, key) {
  const out = Buffer.alloc(32);
  sodium.crypto_auth(out, msg, key);
  return out;
}

module.exports = { digest64, digest32, mac };
