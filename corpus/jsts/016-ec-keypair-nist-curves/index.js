const crypto = require('node:crypto');

const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });

module.exports = { p256, p384 };
