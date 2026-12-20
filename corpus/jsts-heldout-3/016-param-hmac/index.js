const crypto = require('node:crypto');

function mac(alg, key, body) {
  return crypto.createHmac(alg, key).update(body).digest('hex');
}

module.exports = {
  macSha256: (key, body) => mac('sha256', key, body),
};
