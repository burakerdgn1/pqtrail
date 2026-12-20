'use strict';

const crypto = require('node:crypto');

// Legacy content digest. A migration playbook replaces MD5 with SHA-256.
function contentDigest(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

module.exports = { contentDigest };
