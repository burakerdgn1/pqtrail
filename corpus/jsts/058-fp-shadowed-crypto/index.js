const crypto = require('./crypto');

const fake = crypto.createHash('md5').update('x').digest();
const pad = crypto.randomBytes(8);

function inner() {
  const crypto = { subtle: { digest: (alg, d) => [alg, d] } };
  return crypto.subtle.digest('SHA-1', 'data');
}

module.exports = { fake, pad, inner };
