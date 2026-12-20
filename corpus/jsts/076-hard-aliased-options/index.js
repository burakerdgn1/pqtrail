const jwt = require('jsonwebtoken');
const { applyTenant } = require('tenant-config');

const SHARED = { algorithm: 'RS256' };
const TENANT = { algorithm: 'RS256' };
const LEGACY = { expiresIn: '1h' };

const alias = LEGACY;
if (process.env.JWT_ALG) alias.algorithm = process.env.JWT_ALG;
applyTenant(TENANT);
console.log('signing with', SHARED);

const a = (p, k) => jwt.sign(p, k, SHARED);
const b = (p, k) => jwt.sign(p, k, TENANT);
const c = (p, k) => jwt.sign(p, k, LEGACY);
const d = (p, k) => jwt.sign(p, k, { ...SHARED, expiresIn: '5m' });

module.exports = { a, b, c, d };
