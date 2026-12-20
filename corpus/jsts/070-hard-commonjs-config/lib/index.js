const crypto = require('crypto');
const config = require('../config');
const { HMAC, cipher: { name } } = require('../config.js');
const legacy = require('../legacy');

exports.digest = (d) => crypto.createHash(config.digest).update(d).digest();
exports.mac = (k, d) => crypto.createHmac(HMAC, k).update(d).digest();
exports.seal = (k, iv, d) => crypto.createCipheriv(name, k, iv).update(d);
exports.etag = (d) => crypto.createHash(legacy.DIGEST).update(d).digest('hex');
// Exported only under a condition: not a single constant.
exports.derive = (p, s) => crypto.pbkdf2Sync(p, s, 100000, 32, legacy.KDF_DIGEST);
