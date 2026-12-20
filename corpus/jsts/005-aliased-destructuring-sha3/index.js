const { createHash: makeDigest } = require('node:crypto');

function contentId(text) {
  return makeDigest('sha3-256').update(text, 'utf8').digest('hex');
}

module.exports = contentId;
