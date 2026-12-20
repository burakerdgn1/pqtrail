const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const COST = [600000, 32];

function derive(password, salt) {
  return crypto.pbkdf2Sync(password, salt, ...COST, 'sha256');
}

function deriveWith(input) {
  // The position of 'sha1' is unknown: it could be the salt or the digest.
  return crypto.pbkdf2Sync(...input, 'sha1', 'sha512');
}

const issue = (...args) => jwt.sign(...args);
const tag = (data, ...rest) => crypto.createHash('sha256', ...rest).update(data);

module.exports = { derive, deriveWith, issue, tag };
