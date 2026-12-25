'use strict';

const jwt = require('jsonwebtoken');

function issueDefault(payload, secret) {
  return jwt.sign(payload, secret);
}

function issuePss(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'PS256' });
}

function check(token, key) {
  return jwt.verify(token, key, { algorithms: ['RS256', 'HS256'] });
}

module.exports = { issueDefault, issuePss, check };
