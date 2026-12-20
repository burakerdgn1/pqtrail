const crypto = require('node:crypto');

// ECB leaks plaintext patterns; this is the weak usage under test.
function scramble(key, block) {
  const c = crypto.createCipheriv('aes-128-ecb', key, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(block), c.final()]);
}

module.exports = { scramble };
