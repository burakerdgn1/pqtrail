const crypto = require('./crypto-shim');

function etag(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

module.exports = { etag };
