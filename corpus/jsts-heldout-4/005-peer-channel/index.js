'use strict';

const crypto = require('node:crypto');

function startEcdh() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh;
}

function startDh() {
  const dh = crypto.createDiffieHellman(2048);
  dh.generateKeys();
  return dh;
}

function sessionId() {
  return crypto.randomBytes(8);
}

module.exports = { startEcdh, startDh, sessionId };
