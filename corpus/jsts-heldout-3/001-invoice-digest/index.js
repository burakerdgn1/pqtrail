const crypto = require('node:crypto');

function invoiceDigest(payload) {
  return crypto.createHash('sha256').update(payload).digest('hex');
}

function archiveDigest(payload) {
  return crypto.createHash('sha512').update(payload).digest('hex');
}

module.exports = { invoiceDigest, archiveDigest };
