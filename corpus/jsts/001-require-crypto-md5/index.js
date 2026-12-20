const crypto = require('crypto');

function legacyEtag(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

module.exports = { legacyEtag };
