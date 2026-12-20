const crypto = require('crypto');

function withStub(crypto) {
  return crypto.createHash('md5');
}

const buildId = crypto.createHash('sha256').update(__filename).digest('hex').slice(0, 8);

module.exports = { withStub, buildId };
