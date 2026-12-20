const jwt = require('jsonwebtoken');
const { signOptions, verifyOptions } = require('./options');

const issue = (p, k) => jwt.sign(p, k, { ...signOptions, subject: p.id });
const check = (t, k) => jwt.verify(t, k, verifyOptions);
const byHeader = (p, k) => jwt.sign(p, k, { header: { alg: 'ES384', kid: 'k1' } });
const asyncSign = (p, k, done) => jwt.sign(p, k, (err, token) => done(err, token));
const anyAlg = (t, k, algorithms) => jwt.verify(t, k, { ...verifyOptions, algorithms });

module.exports = { issue, check, byHeader, asyncSign, anyAlg };
