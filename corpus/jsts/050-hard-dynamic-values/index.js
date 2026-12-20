const crypto = require('node:crypto');

const envDigest = crypto.createHash(process.env.HASH_ALG || 'sha256');

function encryptWith(cipherName, key, iv, data) {
  return crypto.createCipheriv(cipherName, key, iv).update(data);
}

function handler(req, res) {
  const mac = crypto.createHmac(req.query.alg, 'k').update(req.body).digest('hex');
  res.end(mac);
}

module.exports = { envDigest, encryptWith, handler };
