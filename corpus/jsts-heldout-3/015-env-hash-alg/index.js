const crypto = require('crypto');

const HASH_ALG = process.env.DIGEST_ALG || 'sha256';

function contentId(buf) {
  return crypto.createHash(HASH_ALG).update(buf).digest('hex');
}

module.exports = { contentId };
