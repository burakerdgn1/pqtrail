'use strict';

const crypto = require('crypto');

function stretch(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 120000, 32, 'sha512');
}

function memoryHard(password, salt) {
  return crypto.scryptSync(password, salt, 64);
}

function expand(ikm, salt, info) {
  return crypto.hkdfSync('sha256', ikm, salt, info, 32);
}

module.exports = { stretch, memoryHard, expand };
