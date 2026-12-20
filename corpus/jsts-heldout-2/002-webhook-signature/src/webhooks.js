const { createHmac, timingSafeEqual } = require('crypto');

function mac(algorithm, secret, body) {
  return createHmac(algorithm, secret).update(body).digest('hex');
}

function verifyGithub(secret, body, header) {
  const expected = 'sha256=' + createHmac('sha256', secret).update(body).digest('hex');
  return timingSafeEqual(Buffer.from(expected), Buffer.from(header));
}

function verifyLegacy(secret, body, header) {
  return mac('sha1', secret, body) === header;
}

module.exports = { verifyGithub, verifyLegacy };
