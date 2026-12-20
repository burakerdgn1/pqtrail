const crypto = require('crypto');

function checksum(data, strict) {
  let alg = 'md5';
  if (strict) {
    alg = 'sha256';
  }
  return crypto.createHash(alg).update(data).digest('hex');
}

module.exports = { checksum };
