const jwt = require('jsonwebtoken');

function sessionToken(user, secret) {
  return jwt.sign({ sub: user.id }, secret, { expiresIn: '1h' });
}

function serviceToken(claims, privateKey) {
  return jwt.sign(claims, privateKey, { algorithm: 'RS256' });
}

function readToken(token, publicKey) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

// decode() does no cryptography and is not counted.
const peek = (token) => jwt.decode(token);

module.exports = { sessionToken, serviceToken, readToken, peek };
