const crypto = require('node:crypto');

function tokenId(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

module.exports = { tokenId };
