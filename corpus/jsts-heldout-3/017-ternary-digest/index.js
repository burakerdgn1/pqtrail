const crypto = require('crypto');

function digest(legacy, data) {
  const alg = legacy ? 'sha1' : 'sha256';
  return crypto.createHash(alg).update(data).digest('hex');
}

module.exports = { digest };
