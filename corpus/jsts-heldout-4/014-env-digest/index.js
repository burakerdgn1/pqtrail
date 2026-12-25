'use strict';

const crypto = require('crypto');

function digestBody(body) {
  const alg = process.env.DIGEST_ALG || 'sha256';
  return crypto.createHash(alg).update(body).digest('hex');
}

function stillHashed(body) {
  return crypto.createHash('sha512').update(body).digest('hex');
}

module.exports = { digestBody, stillHashed };
