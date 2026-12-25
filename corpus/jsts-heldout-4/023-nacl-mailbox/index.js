'use strict';

const nacl = require('tweetnacl');

function authTag(msg, key) {
  return nacl.auth(msg, key);
}

function publicFromSecret(sk) {
  return nacl.scalarMult.base(sk);
}

function boxMessage(msg, nonce, theirPk, mySk) {
  return nacl.box(msg, nonce, theirPk, mySk);
}

function nonce() {
  return nacl.randomBytes(24);
}

module.exports = { authTag, publicFromSecret, boxMessage, nonce };
