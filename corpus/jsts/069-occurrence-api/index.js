const crypto = require('node:crypto');

const direct = (data) => crypto.hash('sha256', data);
const stream = (data) => crypto.createHash('sha256').update(data).digest('hex');
const web = (data) => crypto.webcrypto.subtle.digest('SHA-256', data);

function checkAll(algorithm, data, key, sig) {
  const signer = crypto.createSign(algorithm).update(data);
  return crypto.verify(null, data, key, sig) && signer;
}

module.exports = { direct, stream, web, checkAll };
