const crypto = require('crypto');

function digestBody(body) {
  let algorithm = 'sha256';
  const h = crypto.createHash(algorithm);
  return h.update(body).digest('hex');
}

module.exports = { digestBody };
