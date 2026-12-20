const jwt = require('jsonwebtoken');

const ACCESS = { expiresIn: '15m' };
const REFRESH = { expiresIn: '30d', algorithm: 'HS384' };

exports.access = (user, secret) => jwt.sign({ sub: user.id }, secret, ACCESS);

exports.refresh = (user, secret) => jwt.sign({ sub: user.id }, secret, REFRESH);

exports.service = (claims, pem) => jwt.sign(claims, pem, { algorithm: 'RS256' });

exports.middleware = (secret) => (req, res, next) => {
  const raw = req.headers.authorization.slice(7);
  const unverified = jwt.decode(raw);
  req.user = jwt.verify(raw, secret);
  req.issuer = unverified && unverified.iss;
  next();
};
