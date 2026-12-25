'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');

function pickHash(legacy) {
  const alg = legacy ? 'sha1' : 'sha256';
  return crypto.createHash(alg).update('payload').digest('hex');
}

function checkToken(token, key) {
  return jwt.verify(token, key);
}

module.exports = { pickHash, checkToken };
