const crypto = require('crypto');

function hashPassword(password, salt, cb) {
  crypto.pbkdf2(password, salt, 600000, 64, 'sha512', cb);
}

function deriveKeySync(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 310000, 32, 'sha256');
}

module.exports = { hashPassword, deriveKeySync };
