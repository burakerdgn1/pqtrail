const crypto = require('crypto');

exports.fakeKeys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
