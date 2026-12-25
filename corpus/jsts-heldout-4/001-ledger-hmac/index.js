'use strict';

const crypto = require('node:crypto');
const { HASH, MAC } = require('./config');

function fingerprint(body) {
  return crypto.createHash(HASH).update(body).digest('hex');
}

function signWebhook(secret, body) {
  return crypto.createHmac(MAC, secret).update(body).digest('hex');
}

function nonce() {
  return crypto.randomBytes(16).toString('hex');
}

module.exports = { fingerprint, signWebhook, nonce };
