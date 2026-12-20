const jwt = require('jsonwebtoken');

function issueCookie(user, secret) {
  return jwt.sign({ uid: user.id }, secret);
}

function issueAdmin(user, privateKey) {
  return jwt.sign({ uid: user.id, role: 'admin' }, privateKey, { algorithm: 'PS256' });
}

function readCookie(token, secret) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}

module.exports = { issueCookie, issueAdmin, readCookie };
