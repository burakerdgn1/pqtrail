const crypto = require('crypto');

const signing = crypto.generateKeyPairSync('ed25519');
const agreement = crypto.generateKeyPairSync('x25519');

module.exports = { signing, agreement };
