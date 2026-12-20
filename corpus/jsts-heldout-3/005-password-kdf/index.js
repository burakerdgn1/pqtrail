const crypto = require('node:crypto');

function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 210000, 32, 'sha256');
}

function stretchBackup(password, salt) {
  return crypto.scryptSync(password, salt, 32);
}

function deriveSession(ikm, salt, info) {
  return crypto.hkdfSync('sha256', ikm, salt, info, 32);
}

module.exports = { hashPassword, stretchBackup, deriveSession };
